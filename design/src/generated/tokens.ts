// Generated from tokens/*.json by tokens/build.mjs — do not edit by hand.
export const tokens = {
  "brand": {
    "$type": "color",
    "ink": "#101112",
    "base": "#141517",
    "panel": "#202124",
    "lift": "#2B2C30",
    "line": "#35363A",
    "white": "#FAFAF8",
    "ash": "#ACADB7",
    "lime": "#D0FA68",
    "green": "#465D0F",
    "deep": "#293222",
    "iris": "#C2BAFF",
    "violet": "#5846A0",
    "coral": "#FF9888",
    "brick": "#B53327",
    "paper": "#F5F5F1",
    "slate": "#60616B",
    "edge": "#DEDFDB",
    "muted": "#EAEAE6",
    "mint": "#E5F3C9",
    "pure": "#FFFFFF",
    "graphite": "#161614",
    "dusk": "#302C42",
    "lilac": "#C5B8FF",
    "scrim": "#0A0A0D8C"
  },
  "font": {
    "family": {
      "$type": "string",
      "ui": "Geist",
      "mono": "Geist Mono"
    },
    "size": {
      "$type": "dimension",
      "xs": "12px",
      "sm": "14px",
      "md": "16px",
      "lg": "20px",
      "xl": "25px",
      "2xl": "31px",
      "3xl": "39px",
      "4xl": "49px",
      "overline": "11px",
      "meta": "13px",
      "body": "15px",
      "bodyLarge": "17px",
      "input": "18px",
      "title": "22px",
      "screenTitle": "27px",
      "code": "48px"
    },
    "weight": {
      "$type": "fontWeight",
      "regular": "400",
      "medium": "500",
      "semibold": "600",
      "bold": "700"
    },
    "lineHeight": {
      "$type": "number",
      "tight": "1.2",
      "normal": "1.5",
      "relaxed": "1.6"
    },
    "letterSpacing": {
      "$type": "string",
      "text": "-0.018em",
      "tight": "-0.045em"
    }
  },
  "space": {
    "1": "4px",
    "2": "8px",
    "3": "12px",
    "4": "16px",
    "5": "20px",
    "6": "24px",
    "8": "32px",
    "10": "40px",
    "12": "48px",
    "16": "64px",
    "$type": "dimension"
  },
  "radius": {
    "$type": "dimension",
    "s": "8px",
    "m": "14px",
    "l": "20px",
    "xl": "26px",
    "field": "16px",
    "button": "18px",
    "sheet": "40px",
    "pill": "999px"
  },
  "elevation": {
    "$type": "shadow",
    "sm": {
      "color": "#10111214",
      "offsetX": "0px",
      "offsetY": "1px",
      "blur": "2px",
      "spread": "0px"
    },
    "md": {
      "color": "#1011121F",
      "offsetX": "0px",
      "offsetY": "4px",
      "blur": "12px",
      "spread": "0px"
    },
    "lg": {
      "color": "#10111229",
      "offsetX": "0px",
      "offsetY": "12px",
      "blur": "32px",
      "spread": "0px"
    }
  },
  "motion": {
    "duration": {
      "$type": "duration",
      "fast": "150ms",
      "med": "220ms",
      "slow": "300ms"
    },
    "easing": {
      "$type": "cubicBezier",
      "out": [
        0.22,
        1,
        0.36,
        1
      ]
    }
  },
  "z": {
    "$type": "number",
    "base": "0",
    "dropdown": "100",
    "overlay": "200",
    "modal": "300",
    "toast": "400",
    "tooltip": "500"
  },
  "breakpoint": {
    "$type": "dimension",
    "popup": "360px",
    "sm": "600px",
    "md": "900px",
    "lg": "1200px"
  },
  "color": {
    "$type": "color",
    "bg": "#F5F5F1",
    "bgRaised": "#FFFFFF",
    "bgSunken": "#EAEAE6",
    "fg": "#101112",
    "fgMuted": "#60616B",
    "border": "#85867F",
    "line": "#DEDFDB",
    "accent": "#D0FA68",
    "accentHover": "#C2EF52",
    "accentSubtle": "#E5F3C9",
    "accentFg": "#101112",
    "accentText": "#465D0F",
    "info": "#5846A0",
    "infoFg": "#FFFFFF",
    "good": "#1B6E40",
    "goodFg": "#FFFFFF",
    "warning": "#8A5700",
    "warningFg": "#FFFFFF",
    "critical": "#B53327",
    "criticalFg": "#FFFFFF",
    "focusRing": "#5846A0",
    "scrim": "#0A0A0D8C"
  }
} as const;

export const darkColor = {
  "$type": "color",
  "bg": "#141517",
  "bgRaised": "#202124",
  "bgSunken": "#2B2C30",
  "fg": "#FAFAF8",
  "fgMuted": "#ACADB7",
  "border": "#6E7079",
  "line": "#35363A",
  "accent": "#D0FA68",
  "accentHover": "#DDFB8E",
  "accentSubtle": "#293222",
  "accentFg": "#101112",
  "accentText": "#D0FA68",
  "info": "#C2BAFF",
  "infoFg": "#101112",
  "good": "#7FD6A0",
  "goodFg": "#101112",
  "warning": "#F5CD86",
  "warningFg": "#101112",
  "critical": "#FF9888",
  "criticalFg": "#101112",
  "focusRing": "#C2BAFF",
  "scrim": "#0A0A0D8C"
} as const;
