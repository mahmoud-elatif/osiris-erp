# أوزيريس ERP — نسخة السيرفر

نظام شحن وتخليص جمركي على Node/Express + Postgres (Neon).

- `server.js` — السيرفر: تسجيل دخول، مستخدمين وأدوار، سجل حركات، وواجهة /api للعملاء والشحنات والفواتير.
- `schema.postgres.sql` — سكيما قاعدة البيانات (٤٠ جدول) محوّلة من سكيما أوسيريس الأصلية.
- `index.html` — شاشات أوسيريس (٢٣ شاشة) زي ما هي.
- `login.html` — صفحة الدخول.

## التشغيل محليًا
1. `npm install`
2. حط رابط قاعدة Postgres في متغير بيئة: `DATABASE_URL=postgres://...`
3. `npm start` ثم افتح http://localhost:3000

## النشر على Render
1. اعمل Web Service من الريبو ده.
2. Build: `npm install` — Start: `npm start`.
3. في Environment حط `DATABASE_URL` (رابط Neon) و`ADMIN_EMAIL` و`ADMIN_PASSWORD`.

## الأدوار
admin (مدير) — accountant (محاسب) — shipping (موظف شحن) — viewer (مشاهدة فقط).
