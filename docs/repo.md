# A password in git can stay open to an old key

Some teams keep passwords in git, in **locked files**. A tool such as SOPS or age encrypts the file, and only a person with the right key can open it. So everybody can copy the repo, but the passwords stay secret.

That works against the computers of today. But such a file can have an old lock, such as X25519 or RSA. Then somebody can copy the repo now, keep it, and open the file when a large quantum computer exists. They do not need to record a connection.

```sh
sh peek.sh repo
```

This reads each version of each file in the git repo of this folder, also from old commits. It does not need your key, and it does not open a file. It does not send anything.

## `sops updatekeys` does not lock out the old key

SOPS seals the values in a file with an **inner key**. Then it locks one copy of that inner key for each person. When you change the list of keys and run `sops updatekeys`, SOPS makes new copies. The inner key stays the same, and git history still has the old copy.

So the old key can open the file of today, and also a password that you change later. We tried it with sops and age. [This script](../survey/sops.sh) does it again. This is a part of [the result](../survey/sops.txt):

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

`sops` itself refuses the old key, so the change looks complete. But somebody who can open the old lock from git history gets the inner key, and it opens the new passwords too.

The same is true when a person leaves the team. `sops updatekeys` takes their key off the list. But they can still get the inner key from an old copy.

## Repair it in this order: new key, `sops rotate`, new passwords

1. Make a new key. `age-keygen` of age 1.4 makes one with the new lock. Its public part starts with `age1pq1`.
2. Put only the new public key into `.sops.yaml`, and run `sops updatekeys` for each file.
3. Run `sops rotate -i` for each file. This makes a new inner key. Commit the files.
4. Change each password at the service that uses it, and put the new one into the file. Commit again.

If you change the passwords before step 3, the old key can open the new ones. If you leave out step 4, git history still has the same passwords under the old lock.

Keep steps 3 and 4 in two commits. In one commit, git shows the same with `sops rotate` and without it. Then the answer is STOP. If that happened, run `sops rotate` again, commit, and change the passwords again.

Then give the script the commit from step 3. It is the last one before the new passwords:

```sh
sh peek.sh repo . 1a2b3c4
```

Now it ignores older versions. If a file had an old lock, each value in it must change after that commit. If one did not, the answer is STOP. The answer is also STOP if git does not show that you ran `sops rotate`.

The script also looks at files that somebody changed on another branch or behind a tag. If the last version there still has the old inner key or an old value, the file gets its own line. It shows the name of the branch, for example `app.yaml on release`. This is also true for a branch that you merged, if the merge kept the file of your branch. If you do not need the other branch any more, delete it.

Two things count as history, so they do not get a line. One is a branch that still has the same old file as your commit. The other is a tag on an older commit of this branch. Their passwords are the old ones, so change all of them at the service, and do not use that branch or tag any more.

Do step 3 also for a file that never had an old lock, if it came into the repo after the first old one. It can be a copy of the old file with another password, and such a copy has the same inner key. Git does not show that.

After the repair, do not start a new file from an old version in git history, because it brings the old inner key back. The script cannot tell such a copy from a new file, so the answer can be a wrong GOOD.

A file that `age` locked on its own does not need `sops rotate`. Lock the new password with the new key. Do not only lock the old password again.

We tried this with sops 3.13.3 and age 1.4.0 on 25 December 2026.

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

A passphrase counts as safe here, because a quantum computer does not help much against a long one. A short one is easy to guess without such a computer.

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

To open an `.age` file later, somebody also needs your public key. A SOPS file with an age key has that public key inside. With a gpg key, it has only a short number of the key.

## A GOOD is about this copy of the repo

- **Other branches.** Your clone can miss branches and pull requests. The answer shows a `git fetch` line that gets them. If that line has the word `REMOTE`, the name of the remote has odd characters. If you did not choose it, do not type it. Make a new clone from an address that you know, and check the new clone.
- **Other copies.** If you remove an old version from git, a copy of somebody else still has it. So change the password.
- **Your steps.** The script cannot see if a new value is a new password.
- **Commits without a branch.** If you delete a branch, its commits can stay in the repo for a while. The script does not read them. Of your stashes, it reads only the newest one.
- **Files that it does not read.** These are compressed files, files in Git LFS, and files that are not in a commit. If a file in Git LFS has an ordinary name, such as `app.yaml`, you can still get GOOD, with a note. It finds a locked file inside another file only in common forms, such as a Kubernetes Secret.
- **Big files.** If a file over 2 MB can have a lock, the answer is STOP. If its first part already shows an old lock, the answer is BAD. A binary `.age` file can have any size.
- **Submodules.** If the repo has one, the answer is STOP. Check it on its own.
- **Other secrets.** It does not find a password that is not locked, and it does not know each tool. It cannot see who has your keys.

## A repo of somebody else cannot start a program

The settings in `.git/config` can start programs. The script switches off the ones that its git commands could use. [The tests](../tests/test_repo.py) try more than 20 of them. The script also does not get missing files from the internet. It shows odd characters in a file name as numbers.

Other git commands do not switch these settings off. If you do not trust the folder, do not run `git fetch` in it.

A setting can also give git a file that never ends, and then git can take all the memory of your computer. The script switches those settings off too. If an `include` setting leads to a pipe, git waits. Then stop it with Control-C.

If the folder belongs to another user, git refuses to read it, and the answer is STOP with the words of git.

## In a build, get the whole history first

GitHub Actions gets only the last commit, unless you ask for more. Without the older ones, you never get a GOOD.

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0
- run: sh peek.sh repo
```

If you did the repair above, put the commit from its step 3 into that line too: `sh peek.sh repo . 1a2b3c4`. Without it, this step gives STOP each time.

This needs a copy of `peek.sh` in your repo. The Action of this project does not have an input for it.
