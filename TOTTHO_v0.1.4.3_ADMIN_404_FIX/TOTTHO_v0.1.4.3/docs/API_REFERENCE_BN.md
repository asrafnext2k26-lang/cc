# TOTTHO v0.1.0 — API Reference (বাংলা)

Base URL (local): `http://127.0.0.1:5000`
API prefix: `/api/v1`
সব API response JSON envelope ব্যবহার করে: সফল হলে `{"ok": true, "data": ...}`; ব্যর্থ হলে `{"ok": false, "error": {"code": ..., "message": ...}}`। Mutating API-তে একই origin-এর session cookie এবং `X-CSRF-Token` header বাধ্যতামূলক। Page থেকে token `meta[name="csrf-token"]`-এ পাওয়া যায়।

## ১. Authentication ও Session

| Method | Endpoint | Access | কাজ |
|---|---|---|---|
| POST | `/api/v1/auth/signup/start` | Public | ইমেইল, password, confirm password যাচাই; pending account এবং ৬ digit OTP তৈরি |
| POST | `/api/v1/auth/signup/name` | Public | pending signup-এর display name সেট |
| POST | `/api/v1/auth/signup/resend` | Public | cooldown মেনে নতুন OTP পাঠানো |
| POST | `/api/v1/auth/signup/verify` | Public | OTP যাচাই করে account active ও login |
| POST | `/api/v1/auth/login` | Public | Email/password login |
| POST | `/api/v1/auth/logout` | Login | বর্তমান server session revoke |
| POST | `/api/v1/auth/password/forgot` | Public | password reset OTP শুরু; account existence প্রকাশ না করা |
| POST | `/api/v1/auth/password/reset` | Public | OTP যাচাই ও password update; পুরোনো sessions revoke |
| GET | `/api/v1/session` | Public | বর্তমান user ও CSRF token |

## ২. Content, Search, Social ও Media

| Method | Endpoint | Access | কাজ |
|---|---|---|---|
| GET | `/api/v1/search?q=...` | Public | keyword search; article/video ফলাফল ও query log |
| POST | `/api/v1/articles` | Login | নিজের article draft/publish |
| PATCH | `/api/v1/articles/{article_id}` | Owner/Admin | article edit; ownership check |
| POST | `/api/v1/articles/{article_id}/archive` | Owner/Admin | article archive |
| POST | `/api/v1/articles/{article_id}/comments` | Login | comment তৈরি |
| POST | `/api/v1/articles/{article_id}/rating` | Login | ১–৫ rating create/update |
| POST | `/api/v1/articles/{article_id}/save` | Login | saved article যোগ |
| DELETE | `/api/v1/articles/{article_id}/save` | Login | saved article সরানো |
| POST | `/api/v1/videos` | Login | YouTube/Vimeo video link publish/draft |
| POST | `/api/v1/creators/{creator_id}/follow` | Login | creator follow |
| DELETE | `/api/v1/creators/{creator_id}/follow` | Login | creator unfollow |
| PATCH | `/api/v1/me/profile` | Login | নিজের display name ও bio update |
| POST | `/api/v1/media/upload` | Login | নির্দিষ্ট image format ও signature check করে image upload |
| POST | `/api/v1/reports` | Login | article/video/comment/user report |
| POST | `/api/v1/contact` | Public | contact message জমা |
| POST | `/api/v1/support/tickets` | Login | support ticket তৈরি |

## ৩. Admin / CMS APIs

| Method | Endpoint | Access | কাজ |
|---|---|---|---|
| GET | `/api/v1/admin/categories` | Admin | category list |
| POST | `/api/v1/admin/categories` | Admin | main/subcategory create |
| PATCH | `/api/v1/admin/categories/{category_id}` | Admin | category update |
| DELETE | `/api/v1/admin/categories/{category_id}` | Admin | category soft-disable |
| POST | `/api/v1/admin/tags` | Admin | tag create |
| GET | `/api/v1/admin/banners` | Admin | banner mode এবং manual selection দেখা |
| PUT | `/api/v1/admin/banners` | Admin | latest3/most_viewed3/manual mode, interval ও autoplay save |
| GET | `/api/v1/admin/homepage` | Admin | homepage sections list |
| PUT | `/api/v1/admin/homepage` | Admin | homepage sections/config/order save |
| PUT | `/api/v1/admin/settings` | Admin | global site settings update |
| PUT | `/api/v1/admin/navigation` | Admin | header navigation save |
| PUT | `/api/v1/admin/footer` | Admin | footer sections save |
| GET | `/api/v1/admin/users` | Admin | users list |
| PATCH | `/api/v1/admin/users/{user_id}` | Admin | active/suspended status change |
| POST | `/api/v1/admin/comments/{comment_id}/hide` | Admin/Moderator | comment hide |
| POST | `/api/v1/admin/backups` | Admin | SQLite database backup |
| POST | `/api/v1/admin/sitemap/rebuild` | Admin | sitemap rebuild job queue record তৈরি |

## ৪. System / Public Utility Routes

| Method | Endpoint | কাজ |
|---|---|---|
| GET | `/health` | Python app ও database health check |
| GET | `/api/v1/page-map` | সব ৮৯টি canonical page route-এর JSON map |
| GET | `/media/{storage_key}` | validated key দিয়ে local uploaded image serve |
| GET | `/sitemap.xml` | public static pages, published articles ও videos-এর sitemap |
| GET | `/robots.txt` | crawler rules |

## ৫. v0.1.0-তে API সীমাবদ্ধতা

- Personalized recommendation, vector search, AI model runtime নেই; search হলো basic keyword matching।
- Google OAuth endpoints নেই; page/settings interface আছে; live OAuth flow এখনো configure করা হয়নি।
- Self-service email change, password change, account deletion endpoint এখনো নেই।
- Full footer drag canvas, static page rich editor, SEO metadata editor, notification delivery, analytics aggregation, backup restore এখনো সম্পূর্ণ নয়।
- Sitemap rebuild API job record তৈরি করে; asynchronous worker চালায় না।

## ৬. নিরাপত্তা

- Browser-এর mutation request-এ CSRF token লাগে।
- Password hash করা হয়; plain password বা password read API নেই।
- OTP hash + expiry + max attempts + resend cooldown ব্যবহার করা হয়।
- Admin route/API-তে server-side role check আছে।
- Uploaded image file extension-এর পাশাপাশি magic signature যাচাই হয়।
- Rich HTML allow-list sanitizer দিয়ে পরিষ্কার করা হয়; image source কেবল local `/media/`।
- SMTP credential ও application secret `.env`-এ রাখতে হবে; client-side code-এ নয়।
