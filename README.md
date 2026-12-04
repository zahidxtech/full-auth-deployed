# Full authentication system

One Node.js app with email or mobile password login, Google sign-in, verified mobile numbers and password recovery. The interface is in English. Ye guide Windows aur VS Code mein project chalane ke liye hai.

## Pehli baar run karo

1. Node.js **24 ya newer** install karo. ZIP extract karo aur VS Code mein woh folder kholo jahan `package.json` hai.
2. Terminal mein dependencies install karo aur setup chalao.

   ```powershell
   npm install
   npm run setup
   ```

3. Nayi `.env` file mein neeche diye provider settings bharo. Setup ek random `OTP_SECRET` banata hai. Existing `.env` ko setup preserve karta hai.
4. Server start karo aur browser mein **http://localhost:3000** kholo.

   ```powershell
   npm run dev
   ```

`.env` badalne ke baad server restart karo. Sirf tests chalane ke liye credentials ki zarurat nahi hai.

## Provider settings

Gmail se signup, resend aur password recovery ka OTP bhejne ke liye apni local `.env` mein ye do values bharo. `GMAIL_USER` mein usi account ka email address do jisne App Password banaya hai.

```dotenv
GMAIL_USER=your-address@gmail.com
GMAIL_APP_PASSWORD=
```

`GMAIL_APP_PASSWORD` mein Google ka 16-character App Password paste karo aur server restart karo. Google ke dikhaye hue spaces ke saath bhi paste kar sakte ho. App Password banane ke liye sender account par 2-Step Verification chalu honi chahiye. [Google App Password help](https://support.google.com/accounts/answer/185833)

| Feature | .env fields | Dashboard mein kya set karna hai |
| --- | --- | --- |
| Google | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Google Cloud → Google Auth Platform → Clients → Web application. **Authorized redirect URIs** mein `http://localhost:3000/api/auth/callback/google` add karo. Audience testing mode mein ho to apna account test users mein add karo. |
| SMS aur optional email | `DESCOPE_PROJECT_ID`, optionally `DESCOPE_BASE_URL` | SMS ke liye Descope mein SMS OTP enable karo. Agar dono Gmail settings khaali hain, email OTP bhi Descope se jaata hai. Is case mein Descope email delivery bhi enable karo. Regional project ke liye uska HTTPS API host set karo. |
| WhatsApp | `MC_API_KEY`, `MC_PROJECT_ID`, `MC_TEMPLATE_ID` | WhatsApp Now project ka API key, project ID aur Meta-approved authentication template ID bharo. Adapter tumhare sample ka single-message endpoint use karta hai. Template mein `body_1` aur OTP ke liye applicable button parameter hona chahiye. |

Original WhatsApp sample ki example file mein key thi. Agar woh active hai, Message Central dashboard mein rotate karo aur fresh key sirf apni local `.env` mein rakho.

## User flows

- **Signup** first name, last name, email, password aur confirm password leta hai. Email code verify hone par account banta hai. Uske baad mobile number par SMS ya WhatsApp code verify karo.
- **Google** button login aur signup dono forms par hai. Naye Google account par pehle mobile verify karo, phir password set karo. Agli baar complete account seedha dashboard par khulta hai. Google kisi third-party email ka current ownership confirm na kar sake to app pehle us mailbox par code bhejta hai. Verified email se matching existing account link hone par uska original password bana rehta hai.
- **Password login** mein email, 10-digit Indian number ya `+91` number enter karo. Incomplete setup ho to agla pending step khulta hai.
- **Forgot password** mein registered email, SMS ya WhatsApp choose karo. Sahi code ke baad hi naya password set hota hai. Successful reset par account ke purane sessions revoke hote hain. Phir naye password se sign in karo.
- **Resend** 60 seconds ke baad available hai. Local OTP challenge ki validity 5 minutes, maximum guesses 5, aur verified reset permission ki validity 10 minutes hai. Provider ka code isse pehle bhi expire ho sakta hai.

## Data aur hosting

Accounts, password hashes, verified numbers, sessions, OTP flows aur rate limits PostgreSQL ya SQLite mein persist hote hain. `DATABASE_URL` set ho to app PostgreSQL use karti hai; warna local development aur tests ke liye SQLite ka `DATABASE_PATH` (default `data/auth.sqlite`) use hota hai. PostgreSQL tables/indexes app startup par create ho jaate hain; existing SQLite data automatically migrate nahi hota.

Public deployment ke liye managed PostgreSQL database banao aur hosting ke secret/environment settings mein uska private `DATABASE_URL` set karo. `NODE_ENV=production` par `DATABASE_URL` khaali ya missing hua to server SQLite fallback se start nahi hoga; startup error dega. Database provider TLS maangta ho to `PGSSL=true` set karo. `PG_POOL_MAX` optional hai (default `10`). Database URL ko Git mein commit mat karo. PostgreSQL ke saath app ko ephemeral/serverless runtime par bhi chalaya ja sakta hai, kyunki user data persistent database mein rahega. Local SQLite deployments ke liye persistent disk zaroori hai.

Public domain ke liye `APP_ORIGIN` ko exact HTTPS origin par set karo aur Google mein usi origin ke saath `/api/auth/callback/google` register karo. `HOST` local use ke liye loopback hai; `NODE_ENV=production` mein default `0.0.0.0` hai. Login aur OTP request limits direct socket IP use karte hain. Reverse proxy ke peeche clients proxy ka IP limit share karenge.

Vercel par project root wahi folder hona chahiye jahan `package.json` hai. `vercel.json` sabhi paths ko `/api` Node.js Function par bhejta hai. Vercel Project Settings → Environment Variables mein `APP_ORIGIN`, `OTP_SECRET`, aur PostgreSQL `DATABASE_URL` set karo; database provider TLS maange to `PGSSL=true` bhi set karo. `APP_ORIGIN` apne deployed HTTPS domain ka exact origin hona chahiye. Provider credentials (Google, Descope, Message Central, Gmail) bhi wahi set karo jin login/OTP flows ko enable karna hai. Preview aur Production environments ke liye variables alag set kiye ja sakte hain.

Passwords salted scrypt hashes ke roop mein store hote hain. Browser ko HttpOnly session cookie milti hai. Server protected profile ke liye password setup aur phone verification dono enforce karta hai. Gmail aur WhatsApp OTP database mein keyed hash ke roop mein rehte hain. Descope ke returned provider tokens browser ko forward nahi hote.

## Tests

```powershell
npm test
```

Tests temporary in-memory database aur simulated providers use karte hain. Live setup verify karne ke liye apne email aur mobile par signup karo, sign out karke mobile aur password se login karo, phir recovery flow complete karo. WhatsApp test ke liye WhatsApp-enabled Indian number use karo.

## Files

| Path | Kaam |
| --- | --- |
| `server.mjs` | HTTP routes, signup, onboarding, sessions, verification and recovery |
| `lib/providers.mjs` | Descope email/SMS and Google OAuth code exchange |
| `lib/gmail.mjs` | Gmail SMTP email OTP delivery |
| `lib/whatsapp.mjs` | Uploaded Message Central adapter |
| `lib/store.mjs`, `lib/security.mjs` | Database, rate limits, password hashing and input validation |
| `public/` | Responsive forms and dashboard |
| `test/auth.test.mjs` | Authentication flow and adapter tests |

Provider references: [Google web OAuth](https://developers.google.com/identity/protocols/oauth2/web-server), [Google user information](https://developers.google.com/identity/openid-connect/openid-connect), [Descope OTP](https://docs.descope.com/api/otp).
