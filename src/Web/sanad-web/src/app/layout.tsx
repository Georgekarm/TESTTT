import type { Metadata } from "next";
import "./globals.css";
import { SanadProvider } from "@/lib/sanad-store";
import { AuthSessionProvider } from "@/lib/auth-context";

export const metadata: Metadata = {
  title: "سَنَد | Sanad — تحكّم هادي في شبكتك",
  description:
    "منصة سَنَد لفحص وتحصين شبكات الشركات: Active Directory، سياسات GPO، رادار الشبكة، الفايروول متعدد الموردين، حارس الباك أب، وموافقات البصمة الثلاثية.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="ar" dir="rtl" data-theme="light">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link
          rel="preconnect"
          href="https://fonts.gstatic.com"
          crossOrigin="anonymous"
        />
        <link
          href="https://fonts.googleapis.com/css2?family=Alexandria:wght@600;700&family=JetBrains+Mono:wght@400;500;600&family=Readex+Pro:wght@400;500;600;700&display=swap"
          rel="stylesheet"
        />
      </head>
      <body className="min-h-screen antialiased selection:bg-[var(--lapis-100)] selection:text-[var(--lapis-900)]">
        <AuthSessionProvider>
          <SanadProvider>{children}</SanadProvider>
        </AuthSessionProvider>
      </body>
    </html>
  );
}
