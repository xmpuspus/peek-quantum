#!/bin/sh
# The answers of 40 servers that developers use every day: code, packages, images, system downloads, sign-in and AI.
# Each server gets one to three first messages on each of its addresses.
#   sh survey/servers.sh > survey/servers.txt
cd "$(dirname "$0")/.." || exit 1
echo "Checked on $(date -u '+%d %B %Y'), from $(uname -s) $(uname -r)"
echo
sh peek.sh \
  github.com api.github.com gitlab.com bitbucket.org codeberg.org \
  pypi.org files.pythonhosted.org registry.npmjs.org registry.yarnpkg.com index.crates.io static.crates.io \
  proxy.golang.org rubygems.org repo.maven.apache.org repo.packagist.org api.nuget.org formulae.brew.sh \
  registry-1.docker.io ghcr.io quay.io mcr.microsoft.com public.ecr.aws gcr.io \
  archive.ubuntu.com deb.debian.org dl-cdn.alpinelinux.org \
  login.microsoftonline.com accounts.google.com appleid.apple.com sts.amazonaws.com \
  dev.azure.com vercel.com api.cloudflare.com acme-v02.api.letsencrypt.org api.stripe.com slack.com \
  api.openai.com api.anthropic.com generativelanguage.googleapis.com huggingface.co
echo
echo "SSH, with the settings that OpenSSH has by default, and then with the line from docs/fixes.md:"
echo
for host in github.com gitlab.com bitbucket.org; do
  for option in 'Compression=no' 'KexAlgorithms=^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com'; do
    sh peek.sh ssh -F /dev/null -o "$option" $host | head -n 1
  done
done
