# TOTTHO v0.1.4.2 — Windows Launcher Fix

TOTTHO হলো বাংলা Knowledge, Article ও Media Publishing Platform। Frontend: HTML/CSS/Vanilla JavaScript; Backend: Flask; Database: SQLite।

## Windows Setup

1. ZIP Extract করুন এবং VS Code-এ Extract করা project root folder খুলুন (যেখানে `setup.bat`, `start.bat`, `run.py`, `requirements.txt` আছে)।
2. VS Code Terminal (PowerShell) খুলে `.\setup.bat` চালান। প্রথমবার Python virtual environment ও requirements ইনস্টল হবে।
3. Setup শেষ হলে `.\start.bat` চালান। প্রথমবার Server Terminal-এ `TOTTHO Admin Control URL` নামে একটি দীর্ঘ random local URL দেখাবে। URL-টি কপি করে localhost-এ খুলুন।
4. First-run setup form-এ Admin display name, username, email ও password তৈরি করুন। এটি কোনো Public Reader/Creator profile নয়।
5. এরপর public home `http://127.0.0.1:5000` ব্যবহার করুন। Admin Dashboard-এ ঢুকতে Terminal-এ দেখানো দীর্ঘ URL ব্যবহার করুন; Admin login প্রয়োজন।
6. Server বন্ধ করতে Terminal-এ `Ctrl+C` চাপুন।

প্রতিবার চালু করতে শুধু `.\start.bat` যথেষ্ট। `create_admin.bat` শুধু local recovery-এর জন্য; নতুন ইনস্টলেশনে hidden first-run URL থেকে Admin তৈরি করুন।

## Admin & Creator Controls

- Admin: user profile, email, username, bio, role, active/suspend/delete-status, password; article update/publish/archive/delete; video edit/delete; category/subcategory create/edit/delete; tags, comments, reports ও media management।
- Creator: আলাদা Creator Studio, নিজের article/video workflow, inline image uploads/paste, paragraph insertion, profile avatar/banner editing এবং views analytics chart।
- Article editor: rich HTML article body-তে লেখা, heading, inline images, paste image, paragraph insertion; uploaded images `/media/` URLs দিয়ে sanitizer allow-list-এ থাকে।
- Footer: link columns, official social links (YouTube, Facebook, Instagram, TikTok, X, LinkedIn, Telegram, WhatsApp, Pinterest, GitHub, Discord এবং generic website); domain দিয়ে platform icon স্বয়ংক্রিয়ভাবে শনাক্ত হয়; copyright text সম্পাদনা।
- Branding: আলাদা Site Logo ও Site Banner upload; crop, zoom, drag, rotate ও preview। Creator/User/Admin avatar এবং cover/banner-এর জন্যও crop uploader। Media Library-তে upload ও referenced media delete।
- One-click login: Google ও Facebook buttons; OAuth IDs/secrets Admin Integration Settings থেকে encrypted storage-এ সংরক্ষণ।
- Language: প্রথমবার বাংলা/English পছন্দ; পছন্দ cookie-তে সংরক্ষণ। নির্বাচিত ভাষার বিপরীত ভাষায় article ও video content অনুবাদ cache-এ রাখা হয়, original text অপরিবর্তিত থাকে। অনুবাদের জন্য Admin Integration পেজে Google Cloud Translation API key অথবা LibreTranslate endpoint/API key configure করতে হবে।
- Homepage Section Builder: latest articles, popular articles, videos অথবা নির্দিষ্ট category থেকে source নির্বাচন; প্রতি section-এ ৮টি content card (৪ × ২), heading-এ “সব দেখুন” এবং শেষে “আরো দেখুন” link।
- Progressive Feed: listing, category, creator profile এবং search feeds প্রথমে ৮টি item দেখায়; নিচে scroll করলে পরের batch API pagination দিয়ে load হয়।
- Integrations: SMTP, OTP policy, upload limit, Google/Facebook OAuth, one custom API configuration এবং একাধিক named API secrets; secret values আবার browser-এ ফেরত পাঠানো হয় না।
- Runtime: Host, Port, Debug ও session-cookie options Admin থেকে configure করা যায়; Host/Port changes-এর জন্য restart লাগে। Admin Security page থেকে app signing secret rotate করা যায় (যদি `TOTTHO_SECRET_KEY` deployment env override না করে)।
- Admin URL: long random multi-segment path; regenerate করলে নতুন path ব্যবহার করতে server restart প্রয়োজন।

## Important boundaries

- A hidden Admin URL is not authentication. After first setup, Admin login remains mandatory. Do not publish the URL.
- Google/Facebook login buttons become functional only after you create OAuth applications at Google/Meta and enter the provider-issued Client ID/App ID and Client Secret. Register the exact callback URL shown on the Admin Integration page and verify the allowed domain in the provider console.
- API credentials entered under Named API Secrets are encrypted and stored for the platform's integration modules. Saving an API key does not automatically add a provider feature that has not been programmed to use that API.
- Admin can configure application-level runtime settings. DNS, TLS certificates, reverse proxy, public domain mapping, OS services, external email sender verification and hosting-provider environment variables must still be configured at the deployment/hosting layer.
- User deletion is a reversible soft-delete (blocks login and revokes active sessions); content can be retained for audit/integrity. Permanent erasure needs a separate data-retention workflow.
- Analytics are based on page-view events recorded by the current application. Historical data will only exist after real traffic; graphs remain empty on a fresh database.

## Database and files

- SQLite database: `instance/tottho.db`
- Flask signing key: `instance/secret.key` (never share it)
- Random Admin route: `instance/admin_route.txt` (keep private)
- Uploads: `instance/uploads/` (general, original, processed, profiles, site, articles, videos, thumbnails, temporary)
- Translation cache, exports/imports/logs/temp: `instance/storage/`
- Local logos/icons: `static/image/` and `image/`

## QA

The release check validates 89 page definitions (25 public, 13 user, 8 creator, 43 admin), SQLite schema, Jinja parsing, required local assets, route-map count, Python syntax and JavaScript syntax when Node is available. The build environment used for packaging does not have Flask installed and could not reach package indexes, so live Flask request/Browser runtime tests were not performed here. Install dependencies with `setup.bat` and test locally before public hosting. Windows setup now runs through `scripts/setup.ps1`; this PowerShell script could not be executed in the Linux packaging container.
