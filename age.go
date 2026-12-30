package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const (
	recipientFilename       = ".strongbox_recipient"
	defaultIdentityFilename = ".strongbox_identity"
)

var identityFilename string

func ageGenIdentity(desc string) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		log.Fatalf("Failed to generate identity: %v", err)
	}

	fmt.Printf("public key: %s\n", identity.Recipient().String())

	f, err := os.OpenFile(identityFilename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	// we assume that file has a trailing newline
	if _, err := f.Write([]byte(fmt.Sprintf("# description: %s\n# public key: %s\n%s\n", desc, identity.Recipient().String(), identity.String()))); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
}

func ageFileToRecipient(filename string) ([]age.Recipient, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return age.ParseRecipients(file)
}

func ageEncrypt(w io.Writer, r []age.Recipient, in []byte, f string) error {
	// We have to do check the following because age's encryption is non
	// deterministic
	//
	// if there's no difference between the decrypted version of the file
	// at HEAD and the new contents AND file's recipient hasn't changed, do
	// not re-encrypt
	plaintextEqual, err := agePlaintextEqual(in, f)
	if err != nil {
		return err
	}
	if plaintextEqual {
		recipientChanged, err := ageRecipientChanged(f)
		if err != nil {
			return err
		}
		if !recipientChanged {
			fah, err := ageFileAtHEAD(f)
			if err != nil {
				return err
			}
			if _, err := io.Copy(w, bytes.NewReader(fah)); err != nil {
				return err
			}
			return nil
		}
	}

	armorWriter := armor.NewWriter(w)
	wc, err := age.Encrypt(armorWriter, r...)
	if err != nil {
		return fmt.Errorf("Failed to create encrypted file: %w", err)
	}
	if _, err := io.Copy(wc, bytes.NewReader(in)); err != nil {
		return err
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("Failed to close encrypted file: %w", err)
	}
	if err := armorWriter.Close(); err != nil {
		return fmt.Errorf("Failed to close armor: %w", err)
	}
	return nil
}

func ageDecrypt(w io.Writer, in []byte) {
	identityFile, err := os.Open(identityFilename)
	if err != nil {
		// identity file doesn't exist, copy as is and return
		if _, err = io.Copy(w, bytes.NewReader(in)); err != nil {
			log.Println(err)
		}
		return
	}
	defer identityFile.Close()
	identities, err := age.ParseIdentities(identityFile)
	if err != nil {
		// could not parse identity file, copy as is and return
		if _, err = io.Copy(w, bytes.NewReader(in)); err != nil {
			log.Println(err)
		}
		return
	}
	armorReader := armor.NewReader(bytes.NewReader(in))
	ar, err := age.Decrypt(armorReader, identities...)
	if err != nil {
		// couldn't find the key, copy as is and return
		if _, err = io.Copy(w, bytes.NewReader(in)); err != nil {
			log.Println(err)
		}
		return
	}
	if _, err := io.Copy(w, ar); err != nil {
		log.Fatal(err)
	}
}

func agePlaintextEqual(in []byte, f string) (bool, error) {
	command := []string{"cat-file", "-e", fmt.Sprintf("HEAD:%s", f)}
	cmd := exec.Command("git", command...)
	// if git cat-file -e fails, then the file doesn't exist at HEAD, so it's new,
	// meaning we need to encrypt it for the first time
	if _, err := cmd.CombinedOutput(); err != nil {
		return false, nil
	}

	fileAtHEAD, err := ageFileAtHEAD(f)
	if err != nil {
		return false, err
	}
	// potentially re-encrypting SIV file
	if !strings.HasPrefix(string(fileAtHEAD), armor.Header) {
		return false, nil
	}
	var plaintext bytes.Buffer
	ageDecrypt(&plaintext, fileAtHEAD)
	return bytes.Equal(plaintext.Bytes(), in), nil
}

func ageFileAtHEAD(f string) ([]byte, error) {
	command := []string{"cat-file", "-p", fmt.Sprintf("HEAD:%s", f)}
	cmd := exec.Command("git", command...)
	fileAtHEAD, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("failed to read HEAD:%s: %w: %s", f, err, strings.TrimSpace(string(fileAtHEAD)))
	}
	return fileAtHEAD, nil
}

func ageRecipientChanged(filename string) (bool, error) {
	path := filepath.Dir(filename)
	for {
		if fi, err := os.Stat(path); err == nil && fi.IsDir() {
			ageRecipientFilename := filepath.Join(path, recipientFilename)
			// If we found `.strongbox_recipient` - compare it with HEAD version
			if keyFile, err := os.Stat(ageRecipientFilename); err == nil && !keyFile.IsDir() {
				fah, err := ageFileAtHEAD(ageRecipientFilename)
				if err != nil {
					return false, err
				}
				fod, err := os.ReadFile(ageRecipientFilename)
				if err != nil {
					return false, fmt.Errorf("failed to open recipient file: %w", err)
				}
				return !bytes.Equal(fah, fod), nil
			}
		}
		if path == "." {
			break
		}
		path = filepath.Dir(path)
	}

	return false, nil
}
