# Git history can preserve an old key’s access to secrets

SOPS and age encrypt files so teams can store secrets in git and share the repo with people who lack the decryption key.

A sufficiently powerful quantum computer can break the X25519 key exchange or RSA encryption used to protect some file keys. The repository already has the encrypted data.

```sh
sh peek.sh repo
```

The command checks versions of files in the current git repo, including old commits. It reads encryption metadata locally without your key.

## `sops updatekeys` keeps the same file encryption key

SOPS encrypts the values with an inner key. It encrypts a copy of that key for each recipient. When you change recipients and run `sops updatekeys`, SOPS replaces the recipient copies but keeps the same inner key. Git history still has the old recipient copies.

The old recipient can still access passwords added after the update because the file uses the same inner key. [The test script](../survey/sops.sh) reproduces [the recorded result](../survey/sops.txt) with SOPS and age.

```
== Then change both passwords
sh peek.sh repo
  BAD   app.yaml: new lock, but git history has its inner key under X25519
  BAD: an old lock opens 1 of 1 locked files here.
The old key and the file of today:
  sops cannot open it
The old key, the file of today, and the old lock from git history:
  db_password: made-up-2
  mail_password: made-up-2
```

SOPS refuses the old recipient key when asked to open the current file. The old recipient entry is still present in git history.

The same risk applies when a recipient leaves the team. Removing their entry with `sops updatekeys` leaves the underlying file key unchanged.

## Repair it in this order, new key, `sops rotate`, new passwords

1. Make a new key with `age-keygen` from age 1.4. The public key starts with `age1pq1`.
2. Put only the new public key into `.sops.yaml`, and run `sops updatekeys` for each file.
3. Run `sops rotate -i` for each file. This makes a new inner key. Commit the files.
4. Change each password at the service that uses it, and put the new one into the file. Commit again.

If you change passwords before step 3, the new passwords still use the old inner key. If you skip step 4, git history keeps the current passwords under the old key.

Commit steps 3 and 4 separately. With both changes in one commit, Peek cannot distinguish a password change from a key rotation and reports STOP. If you combined them, rotate again, commit, then change the passwords again.

Give Peek the rotation commit from step 3. This must be the last commit before you changed the passwords.

```sh
sh peek.sh repo . 1a2b3c4
```

Peek skips older versions. For a file that used classical encryption, each value must change after the rotation commit. Peek reports STOP for unchanged values or when Git history lacks a separate key rotation.

Peek checks versions on other branches and tags. It reports a separate line for the last version with an old inner key or value, for example `app.yaml on release`. This includes a merged branch when the merge kept your branch’s version. Remove obsolete branches.

Two things count as history, so they do not get a line. One is a branch that still has the same old file as your commit. The other is a tag on an older commit of this branch. Their passwords are the old ones, so change all of them at the service, and do not use that branch or tag any more.

If a file first appeared after the first vulnerable file, run step 3 for it even if it always listed a new recipient. Git history cannot tell whether it copied the old inner key.

After the repair, avoid creating a file from an old version in git history. That can reuse the old inner key and lead to a false GOOD.

For a standalone `age` file, change the password and encrypt it with the new key. The `sops rotate` step applies only to SOPS files.

The test used sops 3.13.3 and age 1.4.0 on 25 December 2026.

## Each file gets one line

| Line | What it means |
|---|---|
| BAD, `old lock` | An old lock opens the file of today |
| BAD, `new lock, but git history has its inner key` | An old copy of the same inner key is in an old commit |
| STOP, `new lock, but git history has it with` an old lock | The file of today has a new lock. Its old versions stay open, so do steps 3 and 4. If you gave a commit, an old version came back after it, maybe on another branch |
| STOP, `not locked here now, but git history has it` | The file went away, or got a new name. Its old versions stay open |
| STOP, `I cannot see that you ran sops rotate` | You gave a commit, but this file can still have the inner key of an old one. Do steps 3 and 4 |
| STOP, `it still has a value from before that commit` | You gave a commit, but one value in this file did not change after it. A comment in a SOPS file is a value too |
| STOP, `it has a value from before you ran sops rotate` | You changed this password too early, so the old inner key opens it. Change it again |
| STOP, `an old file that went away can have it too` | Another file had an old lock and went away. This value is older than your commit, so it can be the same password |
| STOP, `I cannot judge its lock` | A lock that this script cannot read, such as a key of a cloud |
| BAD or STOP, `I cannot judge its lock of today, and git history has` an old lock | The same, and an old commit has the file with an old lock |
| GOOD | A new lock, or a passphrase |

If the script does not find a locked file, the answer is STOP too.

Peek counts passphrase protection as GOOD. That classification assumes a strong passphrase. A short passphrase can be easy to guess on a classical computer.

## It knows six kinds of locked files

| Made with | Answer |
|---|---|
| SOPS with an age key | GOOD for the new kind of key, BAD for an old one or an SSH key |
| SOPS with a gpg key | GOOD for ML-KEM, BAD for RSA and the older curves |
| age | GOOD for the new kind of key, BAD for an old one or an SSH key |
| Sealed Secrets, eyaml with its usual keys | BAD. They use RSA |
| dotenvx, ejson | BAD. They use the older curves |
| A key of a cloud in SOPS or eyaml, eyaml with gpg, git-crypt, a file of gpg, S/MIME | STOP. The file does not show enough |
| A file in Git LFS with a name such as `backup.age` or `secrets.json` | STOP. The repo does not have the file itself |

An `.age` file omits the recipient's public key. SOPS includes that key for age recipients. For GPG recipients, SOPS includes only a short key ID.

## A GOOD is about this copy of the repo

- **Other branches.** Your clone can miss branches and pull requests. The answer shows a `git fetch` line that gets them. If that line has the word `REMOTE`, the name of the remote has odd characters. If you did not choose it, do not type it. Make a new clone from an address that you know, and check the new clone.
- **Other copies.** Removing an old version from git can leave copies elsewhere. Change the password at the service.
- **Password changes.** Peek checks for a changed value. The password change itself happens at the service.
- **Unreferenced commits.** Commits can stay in git after you remove a branch. Peek skips them and reads only the newest stash.
- **Files outside the scan.** Peek skips Git LFS contents and files outside commits. It can detect an age header inside a tar file without unpacking the archive. An ordinary LFS name like `app.yaml` can give GOOD with a note. Peek checks embedded ciphertext only in known formats such as Kubernetes Secrets.
- **Large files.** Peek checks files over 2 MB for signs of encryption. It reports STOP if it finds a marker but cannot classify the file. An old method in its header gives BAD. Peek checks binary `.age` files of any size.
- **Submodules.** Peek reports STOP for a repo with a submodule. Check the submodule separately.
- **Other secrets.** It does not find a password that is not locked, and it does not know each tool. It cannot see who has your keys.

## Peek disables Git settings that can start programs

Peek disables settings in `.git/config` that its git commands could use to start programs. [The tests](../tests/test_repo.py) cover more than 20 settings. Peek skips network fetches for missing files and shows unusual file-name characters as numbers.

Other git commands do not switch these settings off. If you do not trust the folder, do not run `git fetch` in it.

Peek disables settings that direct Git to an unbounded file and could exhaust memory. If an `include` points to a pipe and Git stalls, press Control-C.

If the folder belongs to another user, git refuses to read it, and the answer is STOP with the words of git.

## In a build, get the whole history first

GitHub Actions gets only the last commit, unless you ask for more. Without the older ones, you never get a GOOD.

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0
- run: sh peek.sh repo
```

If you rotated the file keys, pass the commit from step 3 with `sh peek.sh repo . 1a2b3c4`. The check needs that commit to clear STOP after rotation.

This needs a copy of `peek.sh` in your repo. The Action of this project does not have an input for it.
