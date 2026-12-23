// i18n: string files bundled locally (no network). English only for now; add a
// language by adding its file here. The setting (config.json) picks the
// language, and it is applied to <html lang>.
import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import en from "./en.json";

export const SUPPORTED_LANGUAGES = ["en"] as const;
export type Language = (typeof SUPPORTED_LANGUAGES)[number];

/** A saved language that is no longer bundled falls back to English. */
export function resolveLanguage(language: string): Language {
  return SUPPORTED_LANGUAGES.find((l) => l === language) ?? "en";
}

export function initI18n(language: string) {
  const lng = resolveLanguage(language);
  void i18n.use(initReactI18next).init({
    resources: {
      en: { translation: en },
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
