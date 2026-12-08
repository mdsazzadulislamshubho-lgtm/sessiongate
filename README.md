# SessionGate — Cookie Session Portal (extension ছাড়াই)

তুমি যেটা চেয়েছিলে ঠিক সেটাই: **extension লাগবে না।** তোমার নিজের ওয়েবসাইটে (এই portal-এ) user লগইন করলেই ভিতরের সাইটটা **সরাসরি লগইন-করা অবস্থায়** খুলে যাবে।

## কীভাবে কাজ করে

1. **Admin (তুমি)** portal-এ একটা website add করো।
2. **Connect** চাপ দিয়ে ওই সাইটে **একবার নিজে লগইন** করো → **Session Save** চাপ দাও।
   অথবা **Cookie import** দিয়ে Cookie-Editor JSON / raw cookie paste করো।
3. এই একটা **master session** (cookie + localStorage) server-এ **AES-256-GCM encrypted** সেভ থাকে।
4. **User** portal-এ নিজের username/password দিয়ে লগইন করে app-এ click করে।
5. Server master session-টা clone করে ওই user-এর জন্য **আলাদা isolated Chromium browser** খোলে এবং screen-টা stream করে।

### "একটাই সেশন, সবাই কাজ করবে" — আসল কৌশল
সবাই **একই logged-in account**-এ থাকে, কিন্তু প্রত্যেকের **নিজের আলাদা page/mouse/keyboard**। একটাই screen সবাই মিলে চালালে mouse নিয়ে মারামারি হতো — তাই session একটা, browser context প্রত্যেকের আলাদা। Cookie/password **কখনো user-এর browser-এ যায় না** — user শুধু video frame দেখে, তাই cookie চুরি/extract করা যায় না।

## যা যা আছে

- Admin: website add/edit/delete, Connect (login-once), Cookie import (3 format), session Test, disconnect
- User management: account বানানো, কোন app access পাবে, মেয়াদ (দিন), on/off, password reset
- Viewer: mouse, scroll, keyboard, paste, back/forward/reload/home, mobile keyboard, domain lock (allowed domain-এর বাইরে যাওয়া যাবে না)
- Live sessions দেখা, logs, idle timeout (15 min), max concurrent session limit
- Built-in **Demo Site** — আসল account ছাড়াই পুরো flow test করার জন্য (demo / demo123)

## Local-এ চালানো

```bash
npm install
npx playwright install chromium
npm start          # http://localhost:3100
```

প্রথমবার খুললে admin account বানাতে বলবে। তারপর Demo Site-এ Connect → demo/demo123 login → Session Save → user বানাও → user দিয়ে login করে Open করো।

Test: `npm test` (full end-to-end proof + screenshot)

## Live করার জন্য (VPS লাগবে)

এটা Vercel-এ চলবে না — পেছনে আসল Chromium + WebSocket সারাক্ষণ চলতে হয়। একটা ছোট VPS (2GB+ RAM; প্রতি concurrent user ~300–500MB) হলেই হবে:

```bash
# Fresh Ubuntu VPS-e ek command-ei live (Docker install + secret + start):
sudo bash deploy.sh
# Domain + HTTPS shoho:
sudo DOMAIN=gate.tomar-domain.com bash deploy.sh
```

`deploy.sh` নিজেই `MASTER_KEY` secret বানিয়ে `.env`-এ রাখে — ওই ফাইলটা backup রাখো, হারালে saved session আর পড়া যাবে না।

## সৎ সীমাবদ্ধতা (জেনে রাখো)

- **Session expire হলে** admin-কে আবার Connect করে login করে save করতে হবে। Test button দিয়ে যেকোনো সময় check করা যায় logged-in আছে কিনা।
- কিছু সাইট (Google, Facebook জাতীয়) datacenter IP / নতুন browser দেখলে extra verification চাইতে পারে — সব সাইটে 100% guarantee নেই।
- সব user একই account-এ থাকে বলে account-এর ভিতরের data (history, saved কাজ) সবাই দেখতে পেতে পারে। নিজের/licensed account ছাড়া অন্যের account share করা ওই সার্ভিসের terms ভাঙতে পারে — সেটা তোমার দায়িত্ব।
- `data/` folder-এ encrypted session + user data থাকে — backup রাখো, কারো সাথে share কোরো না।
