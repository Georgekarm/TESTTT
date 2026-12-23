
import React from "react";
import Link from "next/link";
import { SanadLogo } from "@orig/components/brand/SanadLogo";

export default function NotFoundPage() {
  return (
    <div className="min-h-screen bg-girih-light flex flex-col items-center justify-center p-6 text-center space-y-5">
      <SanadLogo size="lg" />
      <h1 className="font-display text-3xl sm:text-4xl font-bold text-[var(--text-primary)]">
        الصفحة دي مش موجودة… بس شبكتك لسه في أمان.
      </h1>
      <p className="text-sm text-[var(--text-secondary)] max-w-md">
        تأكد من الرابط أو ارجع للوحة التحكم الرئيسية لمساحة عملك.
      </p>
      <div className="flex items-center gap-3 pt-2">
        <Link
          href="/t/nile-trading/today"
          className="px-5 py-3 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
        >
          افتح لوحة النهارده
        </Link>
        <Link
          href="/"
          className="px-5 py-3 rounded-xl border border-[var(--border-strong)] text-xs font-bold"
        >
          الصفحة الرئيسية
        </Link>
      </div>
    </div>
  );
}
