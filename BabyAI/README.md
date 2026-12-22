# Baby AI v1.0 (standalone app: phone and PC each run on their own)

No PC has to be on. Each device holds its own encrypted copy of Baby AI's world and thinks by
calling the brain directly. Both copies meet in your private GitHub storage repo, which is the logical storage.

## One-time setup
1. Put this folder's contents in your code repo (the folder named "web" must be inside it).
   Add the workflow file as  .github/workflows/run.yml  (GitHub: Add file > Create new file, type that path).
2. Repo Settings > Pages > Build and deployment > Source: GitHub Actions.
   (Free GitHub accounts need this code repo to be PUBLIC for Pages. There are no secrets in the code.)
3. Make a SEPARATE repo, PRIVATE and empty, e.g. baby-storage.
4. GitHub > Settings > Developer settings > Fine-grained tokens > new token. Only that storage repo,
   permission Contents: Read and write.
5. Open the Actions tab, wait for green. Your app address is https://YOURNAME.github.io/REPONAME/

## On each device (phone and PC)
- Open the address. Phone: browser menu > Add to Home screen / Install. PC (Chrome/Edge): Install icon in address bar.
- Create the SAME passphrase on both. Settings: paste your Anthropic key, your storage repo and token, tap Sync now.
- Optional: Settings > Fingerprint / face unlock.
- Talk: tap Talk for voice-to-voice (Chrome/Edge on PC, Chrome on Android). Say "stop talking" to end.

Passphrase lost = data unrecoverable. That is what keeps it private.
