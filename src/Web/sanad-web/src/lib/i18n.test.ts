import test from "node:test";
import assert from "node:assert/strict";
import {
  localizePersonName,
  localizeRelativeTime,
  localizeSite,
  localizeText,
  t,
} from "./i18n";

const ARABIC_CHAR_REGEX = /[\u0600-\u06FF]/;

test("t() returns Arabic for ar and English for en", () => {
  assert.equal(t("ar", "مرحباً", "Hello"), "مرحباً");
  assert.equal(t("en", "مرحباً", "Hello"), "Hello");
});

test("localizeSite translates all known branch identifiers cleanly to English", () => {
  for (const site of [
    "كل الفروع",
    "القاهرة",
    "الإسكندرية",
    "المقر الرئيسي — القاهرة",
    "فرع الإسكندرية",
    "فرع المعادي الجديد",
  ]) {
    const en = localizeSite("en", site);
    assert.ok(!ARABIC_CHAR_REGEX.test(en), `Expected zero Arabic in "${en}"`);
    assert.ok(en.length > 0);
  }
  assert.equal(localizeSite("ar", "القاهرة"), "القاهرة");
});

test("localizePersonName removes all Arabic characters in English mode", () => {
  const samples = [
    "كريم عادل (بصمة WebAuthn)",
    "منى الشاذلي",
    "أحمد سمير",
    "مصطفى حسن",
    "سلمى نبيل",
    "طارق المنصوري",
    "تغيير مباشر من السيرفر",
  ];
  for (const name of samples) {
    const en = localizePersonName("en", name);
    assert.ok(!ARABIC_CHAR_REGEX.test(en), `Residual Arabic found in person name "${en}"`);
  }
});

test("localizeRelativeTime converts Arabic relative timestamps and Arabic-Indic digits cleanly", () => {
  assert.equal(localizeRelativeTime("en", "الآن"), "Just now");
  assert.equal(localizeRelativeTime("en", "اليوم • 06:00 ص"), "Today • 06:00 AM");
  assert.equal(localizeRelativeTime("en", "أمس • 04:00 م"), "Yesterday • 04:00 PM");
  assert.equal(localizeRelativeTime("en", "٠١:٠٨ م"), "01:08 PM");
  assert.equal(localizeRelativeTime("en", "١٢:٣٢ ص"), "12:32 AM");
  assert.equal(localizeRelativeTime("en", "منذ 5 دقائق"), "5 min ago");
  assert.equal(localizeRelativeTime("en", "منذ 3 ساعات"), "3 hr ago");
});

test("localizeText guarantees zero residual Arabic characters in English output", () => {
  const samples = [
    "مُدار بواسطة سَنَد",
    "تعديل يدوي خارج سَنَد",
    "رصد Drift خارجي في سياسة Corp-Logon-Security-Policy",
    "حسابات المغادرين معزولة تلقائياً",
    "رسالة ديناميكية جديدة من الخادم: 10.10.20.15",
    "مزامنة تفاضلية ناجحة لـ 1,240 كائن في الدليل و 63 جهازاً",
  ];
  for (const sample of samples) {
    const en = localizeText("en", sample);
    assert.ok(!ARABIC_CHAR_REGEX.test(en), `Residual Arabic found in "${en}"`);
    assert.ok(en.trim().length > 0);
  }
});
