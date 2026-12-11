// i18n: English + Hindi string files, bundled locally (no network). The
// language comes from settings (config.json) and is applied to <html lang>.
import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import en from "./en.json";
import hi from "./hi.json";

export const SUPPORTED_LANGUAGES = ["en", "hi"] as const;
export type Language = (typeof SUPPORTED_LANGUAGES)[number];

export function initI18n(language: string) {
  const lng: Language = (SUPPORTED_LANGUAGES as readonly string[]).includes(language)
    ? (language as Language)
    : "en";
  void i18n.use(initReactI18next).init({
    resources: {
      en: { translation: en },
      hi: { translation: hi },
    },
    lng,
    fallbackLng: "en",
    interpolation: { escapeValue: false }, // React escapes by default
  });
  document.documentElement.lang = lng;
  return lng;
}

export function setLanguage(lng: Language) {
  void i18n.changeLanguage(lng);
  document.documentElement.lang = lng;
}

export default i18n;
