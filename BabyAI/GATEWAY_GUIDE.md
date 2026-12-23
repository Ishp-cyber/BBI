# Baby AI Web Gateway (your own private web-fetcher, free)

Why: browsers stop apps from reading other websites. The gateway is a tiny program on Cloudflare's free
network that fetches pages for Baby AI. It answers ONLY requests that carry your secret token.
Because it runs on Cloudflare's servers, sites that are blocked in your country can often still be read,
as long as they are public. Sites that need a login, or that block Cloudflare, will not work.

## Steps (about 10 minutes, no card needed)
1. Go to dash.cloudflare.com and create a free account.
2. Left menu: Workers & Pages > Create > Create Worker. Name it  babyai-gateway  > Deploy.
3. Tap Edit code. Delete everything, paste the whole contents of  gateway/worker.js , tap Deploy.
4. Worker > Settings > Variables and Secrets:
   - Add a SECRET named TOKEN. Value: a long random password you make up (20+ characters). Save it somewhere.
   - Add a variable CONTACT with your email (the SEC asks who is reading its filings).
   - Optional: variable ALLOWED_ORIGIN = your app address, e.g. https://yourname.github.io
5. Copy the worker address (looks like https://babyai-gateway.yourname.workers.dev).
6. Baby AI > Settings > Web gateway: paste the address and the TOKEN, Save, tap Test.

## Turn on the server room (my fast brain)
In the Worker: Settings > Bindings > Add > Workers AI. Variable name: AI. Deploy.
That gives Baby AI an open AI model running on Cloudflare's powerful chips, answering in seconds.
No Claude, no ChatGPT, no company AI key. Cloudflare gives a free daily allowance (check their pricing page for the
current size). Optional variable MODEL lets you pick another open model from the Workers AI catalog
(default: @cf/meta/llama-3.1-8b-instruct). If you pass the daily limit it resets the next day, or Baby AI falls back
to its on-device brain if you downloaded one.
Sharing: give a friend a smart link (Settings > Link another device). They use your allowance. Change TOKEN to cut them off.

## What it can do
/think the AI brain (POST)
/search  web search (best effort)     /read  any public page     /yt  YouTube captions (best effort)
/feed  RSS or Atom feeds (news sites, YouTube channel feeds, public Mastodon-style feeds)
/sec   SEC filings for a stock ticker: the real primary source for company news
/audio public audio files and podcast episodes under 40 MB (never YouTube, TikTok, Instagram, X, Facebook, Vimeo or Spotify)

## Honest limits
- X, Truth Social, Instagram and TikTok keep most content behind logins and bot walls. The gateway
  cannot log in as you and I will not build anything that breaks their rules. Public pages sometimes work.
  Official access is their paid or approved APIs, which need your own keys.
- YouTube captions and web search are unofficial and can break when those sites change.
