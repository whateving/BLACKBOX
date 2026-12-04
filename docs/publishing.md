# Publishing to GitHub

Use GitHub’s private commit email for the commit author. Copy the exact noreply address shown under [GitHub Settings → Emails](https://github.com/settings/emails). It can include a numeric account ID. GitHub’s email privacy setting also needs to be reflected in local Git configuration. [GitHub commit email documentation](https://docs.github.com/en/account-and-profile/how-tos/email-preferences/setting-your-commit-email-address)

From the project root, configure the identity for this repository. Replace the placeholders with your public name and exact GitHub noreply address:

```sh
git config --local user.name "YOUR_PUBLIC_NAME"
git config --local user.email "YOUR_EXACT_GITHUB_NOREPLY_ADDRESS"
git diff --cached --stat
git commit -m "Initial release of BLACKBOX"
```

Create an empty repository on GitHub, then add its HTTPS URL. For example, replace YOUR_USERNAME and use your chosen repository name:

```sh
git remote add origin https://github.com/YOUR_USERNAME/BLACKBOX.git
```

Push using a terminal prompt. This command clears the credential helper list for this invocation, clears any configured HTTP authorization headers, and bypasses askpass programs:

```sh
env -u GIT_ASKPASS -u SSH_ASKPASS GIT_TERMINAL_PROMPT=1 git -c core.askPass= -c credential.helper= -c http.extraHeader= push -u origin main
```

Enter your GitHub username at the username prompt. Paste the token at the password prompt. Terminal password entry is hidden. The token needs permission to write repository contents. Supply it only to the prompt. The empty helper configuration bypasses the saved macOS credential helper and prevents this invocation from saving credentials through a helper. [Git credential helper documentation](https://git-scm.com/docs/gitcredentials/2.42.0.html)

If origin already exists, inspect `git remote -v` and use `git remote set-url origin https://github.com/YOUR_USERNAME/BLACKBOX.git` to correct its URL. Use a clean HTTPS URL without a token.

Before publishing, inspect `git diff --cached`. Project ignores exclude virtual environments, Python caches, the local case database and macOS metadata. An example review is to confirm that the staged screenshot contains synthetic data and that every staged demo fixture uses fictional identifiers.
