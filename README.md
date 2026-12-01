# کلاس کاداد [آفلاین] — Node.js / cPanel

نسخه Node.js مخصوص هاست‌های cPanel دارای **Setup Node.js App / Application Manager**.

## نصب روی cPanel
1. از cPanel وارد **Setup Node.js App** شوید و یک برنامه بسازید.
2. Node.js 18 یا بالاتر را انتخاب کنید.
3. Application root را روی پوشه پروژه و Startup file را روی `app.js` بگذارید.
4. در بخش Environment Variables مقادیر فایل `.env.example` را وارد کنید.
5. از بخش Run NPM Install وابستگی‌ها را نصب کنید.
6. فایل `database/schema.sql` را در MySQL Database Wizard / phpMyAdmin اجرا کنید.
7. برنامه را Restart کنید.

> همه هاست‌های cPanel امکان اجرای Node.js ندارند. وجود گزینه Setup Node.js App در هاست ضروری است. این پروژه برای اجرای Passenger در cPanel آماده شده و نیازی به اجرای دائمی دستی در ترمینال ندارد.

## متغیرهای ضروری
`DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `SESSION_SECRET`, `DATA_ENCRYPTION_KEY`, `SMSIR_API_KEY`, `SMSIR_TEMPLATE_ID`.

برای `SESSION_SECRET` و `DATA_ENCRYPTION_KEY` دو مقدار تصادفی مستقل و قوی بسازید. کلیدها را داخل GitHub قرار ندهید.

## SMS.ir
ارسال کد از Verify API پیامکی SMS.ir انجام می‌شود. شناسه قالب باید در پنل SMS.ir ساخته شده و متغیر قالب آن مطابق `SMSIR_OTP_PARAMETER` (پیش‌فرض Code) باشد.

## وضعیت فعلی
- ورود با شماره موبایل و OTP از SMS.ir
- تکمیل پروفایل بار اول با نام، کد ملی، تاریخ تولد و نقش
- رمزنگاری کد ملی و نگهداری HMAC برای جست‌وجو
- پنل اولیه با نقش معلم/دانش‌آموز
- ایجاد کلاس و پیوستن با کد عضویت
- اسکیمای MySQL برای تکالیف، منابع جلسه و پیام‌ها

بخش‌های مدیریت تکلیف، پیام‌رسانی و نمایشگر منابع در مراحل بعدی تکمیل می‌شوند.

## حریم خصوصی
از داده آزمایشی استفاده کنید. برای استفاده واقعی با دانش‌آموزان، رضایت سرپرست، سیاست نگهداری داده و الزامات قانونی را پیش از انتشار بررسی کنید.
