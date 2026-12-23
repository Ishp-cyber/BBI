# Baby AI v1.4 (standalone app: phone and PC each run on their own)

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
- Create the SAME passphrase on both. Settings > Brain: choose "My own brain" (free, on-device, offline) or Claude (needs a key).
  Then add your storage repo and token and tap Sync now.
- Own brain needs WebGPU (Chrome/Edge on PC, Chrome on a newer Android). First start downloads the model once.
- Optional: Settings > Fingerprint / face unlock.
- Talk: tap Talk for voice-to-voice (Chrome/Edge on PC, Chrome on Android). Say "stop talking" to end.

Passphrase lost = data unrecoverable. That is what keeps it private.


## v1.2 additions
- Own brain is the default (no Anthropic key needed). Claude is an optional teacher.
- Prove it: /prove claim checks where a claim comes from, flags echoes and non-primary news, shows visual source cards.
  For real source checks and stock filings, set up the web gateway (GATEWAY_GUIDE.md).
- Key code: Settings > Security > Set up key code. Open web/pk.html (Baby AI Key) as its own app on your phone.
  It shows a 6-digit code after Face ID. Baby AI then needs passphrase + code.
- Locks itself after 5 minutes without use. Name each device in Settings.
- Labs: /task does a job, checks it, saves finished products, and keeps lessons from failures.
  /wrong teaches it a mistake, /good rates an answer, Settings > Export saves approved answers for future training.

## v1.3: it can listen
- It turns speech into text itself, on the device (Whisper). No captions needed, nothing uploaded.
- 🎧 Listen to a file: any audio or video file on your device (voice memos, lectures, meetings, clips you are allowed to keep).
- 🖥 Listen to a tab (PC, Chrome or Edge): play a video or livestream in another tab, share that tab with audio, and Baby AI listens as it plays.
- 🎤 Listen live: through the microphone. On a phone, this also picks up a video playing out loud.
- /listen link: a direct public audio file or podcast episode (needs the web gateway).
- Settings > Ears: choose English-fast or many-languages, then Download my ears (one time).
- Only listen to what you have the right to listen to. Tell people when you are recording a conversation.
- Captions (/yt) still work as a quick fallback.

## v1.4: fast, independent brain
- No Claude or ChatGPT anywhere. Two brains, both mine:
  1. Server room: an open model on Cloudflare's GPUs through YOUR gateway. Seconds per answer. Set up in GATEWAY_GUIDE.md.
  2. On this device: private and offline. Speed depends on your graphics card. Pick Fast, Balanced or Smart.
- Slang and words: it starts with a small dictionary (what's up, bet, no cap...). If it does not know a word it asks, and
  you can say "rizzler means someone with charm" or /means word | meaning. It remembers.
- Smart link: Settings > Link another device gives a private link plus a passkey. Open it on the new device, type the passkey.
- Downloads: the Actions run now makes BabyAI-Setup with the PC launcher and phone steps.
