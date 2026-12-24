"use client";

import React from "react";
import Link from "next/link";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { useSanad } from "@/lib/sanad-store";

export default function NotFoundPage() {
  const { lang } = useSanad();
  const isAr = lang === "ar";

  return (
    <div className="min-h-screen bg-girih-light flex flex-col items-center justify-center p-6 text-center space-y-5">
      <SanadLogo size="lg" lang={lang} />
      <h1 className="font-display text-3xl sm:text-4xl font-bold text-[var(--text-primary)]">
        {isAr
          ? "الصفحة دي مش موجودة… بس شبكتك لسه في أمان."
          : "This page doesn't exist — but your network is still safe."}
      </h1>
      <p className="text-sm text-[var(--text-secondary)] max-w-md">
        {isAr
          ? "تأكد من الرابط أو ارجع للوحة التحكم الرئيسية لمساحة عملك."
          : "Check the link or head back to your primary workspace dashboard."}
      </p>
      <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
        <Link
          href="/t/nile-trading/today"
          className="px-5 py-3 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
        >
          {isAr ? "افتح لوحة النهارده" : "Open Today Overview"}
        </Link>
        <Link
          href="/"
          className="px-5 py-3 rounded-xl border border-[var(--border-strong)] text-xs font-bold"
        >
          {isAr ? "الصفحة الرئيسية" : "Back to Home"}
        </Link>
      </div>
    </div>
  );
}
