![Strongbox](strongbox-logo.png)

Encryption for Git users.

Strongbox makes it easy to encrypt and decrypt files stored in Git, with
minimal divergence from a typical Git workflow. Once installed, Strongbox
enables normal use of commands such as `git diff` etc. and all of the files
that should be encrypted in the repository remain decrypted on your working
copy.

It supports use of different keys per directory if wanted. It can cover as many
or as few files as you wish based on
[.gitattributes](https://www.git-scm.com/docs/gitattributes)

## Installation

You can obtain a binary from https://github.com/uw-labs/strongbox/releases

Alternatively, assuming you have a working [Go](https://golang.org) installation, you can
install via the following command:

```console
$ go install github.com/uw-labs/strongbox/v2@latest
```

### Homebrew

If you're on macOS or Linux and have [Homebrew](https://brew.sh/) installed,
getting Strongbox is as simple as running:

```console
$ brew install uw-labs/tap/strongbox
```

## Usage

Strongbox supports [age](https://github.com/FiloSottile/age) and
[siv](https://pkg.go.dev/github.com/jacobsa/crypto/siv?utm_source=godoc)
encryption. Age is the recommended option.

| encryption | identity / keyring file | recipient / key file |
| ---------- | ----------------------- | -------------------- |
| age        | .strongbox_identity     | .strongbox_recipient |
| siv        | .strongbox_keyring      | .strongbox-keyid     |

If both identity / key files are present in the same directory,
`.strongbox_identity` (age) will be preferred.

1. As a one time action, install the plugin by running `strongbox -git-config`.
   This will edit global Git config to enable Strongbox filter and diff
   configuration.

2. In each repository you want to use Strongbox, create `.gitattributes` file
   containing the patterns to be managed by Strongbox.

   For example:

   ```
   secrets/* filter=strongbox diff=strongbox merge=strongbox
   ```

3. Generate a key to use for the encryption, for example:
   ```console
   strongbox -gen-identity my-key
   ```
   This will generate a new [age](https://github.com/FiloSottile/age) keypair
   and place it in `~/.strongbox_identity`. You can specify alternative
   location using `-identity-file` flag or setting `$HOME` envvar.
   The generated public key is printed when the command completes:
   ```console
   public key: age1pq1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx...
   ```
   New keys are post-quantum (`age1pq1...`, with private keys
   `AGE-SECRET-KEY-PQ-1...`) and are about 2000 characters long, so
   `.strongbox_recipient` holds a single long line. Files encrypted to such
   a key can only be decrypted by a strongbox built against age v1.3.0 or later.

   Upgrade strongbox everywhere the identity file is used *before* adding a
   post-quantum key to it, or generate the key into its own file with
   `-identity-file`. Older strongbox reads an identity file as a whole and stops
   at the first key it does not recognise, so one post-quantum key makes it fail
   to decrypt every age file for that identity, including the classic ones it
   could read the day before - silently, by copying ciphertext through. That is
   how a CI job ends up deploying encrypted files as if they were plaintext.

   Legacy keys (`age1...`, private key `AGE-SECRET-KEY-1...`) keep working for
   both encryption and decryption, but age considers them unsafe against future
   quantum computers, see https://age-encryption.org/pq-warning.

4. Add this public key in the file `.strongbox_recipient` in your repository
   (https://github.com/FiloSottile/age?tab=readme-ov-file#recipient-files).
   This can be in the same directory as the protected resource(s) or any parent
   directory. When searching for `.strongbox_recipient` for a given resource,
   Strongbox will recurse up the directory structure until it finds the file.
   This allows using different keys for different subdirectories within a
   repository.

5. If the Strongbox identity file is stored in a different location `-identity-file`
   can be used. ie `strongbox [-identity-file <identity_file_path>]
   -gen-identity key-name`

## Existing project

Strongbox uses [clean and smudge
filters](https://git-scm.com/book/en/v2/Customizing-Git-Git-Attributes#filters_a)
to encrypt and decrypt files.

If you are cloning a project that uses Strongbox, you will need to have
identity in your Strongbox identity file prior to cloning (checkout). Otherwise
that filter will fail and not decrypt files on checkout.

If you already have the project locally and added identity, you can remove and
checkout the files to force the filter:
```
rm <files> && git checkout -- <files>
```

## Verification

Following a `git add`, you can verify the file is encrypted in the index:

```console
$ git show :/path/to/file
```

Verify a file is encrypted in the commit:

```console
$ git show HEAD:/path/to/file
```

What you should see is a Strongbox encrypted resource, and this is what would
be pushed to the remote.

Compare an entire branch (as it would appear on the remote) to master:

```console
$ git diff-index -p master
```

## Key rotation

To rotate keys, replace the value in `.strongbox_recipient` with the new
recipient, then `touch` all files/directories covered by `.gitattributes`. All
affected files should now show up as "modified".

Replace the recipient, do not append a second key: age refuses to encrypt to a
file that mixes a legacy `age1...` and a post-quantum `age1pq1...` recipient
with `incompatible recipients: can't mix post-quantum and classic recipients`,
because the file would only be as strong as the weakest recipient. A repository
that lists several recipients needs all of them replaced in the same commit.

Re-encrypting only protects the revisions made after it. The blobs already in
history stay encrypted to the legacy key, so keep that identity for as long as
the history matters: checking out an old revision, bisecting, reverting and the
merge driver all need it to read that ciphertext.

Re-encrypting also does not undo the exposure. Ciphertext an attacker has
already recorded stays readable by a future quantum computer, so secrets that
have to outlive that need rotating themselves, not just re-encrypting.

## Security

Strongbox uses [age](https://github.com/FiloSottile/age) and SIV-AES as defined
in rfc5297.

Keys generated with `-gen-identity` are post-quantum (ML-KEM-768 combined with
X25519), and legacy X25519 keys are still supported.

## Testing

Run integration tests:

```console
$ make test
```

## SIV manual decryption
Following commands can be used to decrypt files outside of the Git flow:

```console
# decrypt using default keyring file `$HOME/.strongbox_keyring`
strongbox -decrypt -recursive <path>

# decrypt using `keyring_file_path`
strongbox -keyring <keyring_file_path> -decrypt -recursive <path>

# decrypt using private key `<key>`
strongbox -key <key> -decrypt -recursive <path>

# decrypt single file with given key
strongbox -decrypt -key <key>
```

## Known issues

### Clone file ordering (SIV only)

Given a `.strongbox-keyid` in the root of the repository and an encrypted file
in the same directory,*and* alphabetically it comes before the key-id file.

Git checks out files alphanumerically, so if the strongboxed file is being
checked out before the `.strongbox-keyid` is present on disk, strongbox will
fail to find the decryption key.

Order of files being cloned is dictated by the index.

#### Workarounds

1. Clone repository, let the descryption fail. Delete encrypted files and do
   `git checkout` on the deleted files.
2. Move affected files down to a subdirectory from `.strongbox-keyid` file
