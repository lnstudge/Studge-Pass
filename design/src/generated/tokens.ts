// Generated from tokens/*.json by tokens/build.mjs — do not edit by hand.
export const tokens = {
  "brand": {
    "teal": {
      "50": "#E6F4F3",
      "100": "#C2E5E2",
      "200": "#96CBC7",
      "300": "#63ABA5",
      "400": "#3D8B84",
      "500": "#25706A",
      "600": "#1A5D58",
      "700": "#144B47",
      "800": "#123B38",
      "900": "#0F2E2C",
      "$type": "color"
    },
    "neutral": {
      "0": "#FCFBFA",
      "50": "#F6F5F3",
      "100": "#EDEBE8",
      "200": "#DCD9D4",
      "300": "#C4BFB8",
      "400": "#A39C93",
      "500": "#857E76",
      "600": "#6B655D",
      "700": "#54504A",
      "800": "#3A3733",
      "900": "#26241F",
      "950": "#1B1917",
      "$type": "color"
    }
  },
  "dataviz": {
    "$type": "color",
    "teal": "#2F7B74",
    "blue": "#4E7FB8",
    "amber": "#D9A441",
    "coral": "#D96C5F",
    "green": "#5FA37A",
    "slate": "#8A94A6"
  },
  "font": {
    "family": {
      "$type": "string",
      "ui": "Figtree",
      "devanagari": "Noto Sans Devanagari",
      "bengali": "Noto Sans Bengali",
      "tamil": "Noto Sans Tamil",
      "telugu": "Noto Sans Telugu"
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
      "4xl": "49px"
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
    "s": "6px",
    "m": "10px",
    "l": "16px",
    "pill": "999px"
  },
  "elevation": {
    "$type": "shadow",
    "sm": {
      "color": "#1B1917",
      "offsetX": "0px",
      "offsetY": "1px",
      "blur": "2px",
      "spread": "0px",
      "alpha": 0.08
    },
    "md": {
      "color": "#1B1917",
      "offsetX": "0px",
      "offsetY": "4px",
      "blur": "12px",
      "spread": "0px",
      "alpha": 0.12
    },
    "lg": {
      "color": "#1B1917",
      "offsetX": "0px",
      "offsetY": "12px",
      "blur": "32px",
      "spread": "0px",
      "alpha": 0.16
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
    "bg": "#F6F5F3",
    "bgRaised": "#FCFBFA",
    "fg": "#1B1917",
    "fgMuted": "#6B655D",
    "border": "#857E76",
    "accent": "#144B47",
    "accentHover": "#1A5D58",
    "accentSubtle": "#E6F4F3",
    "accentFg": "#FFFFFF",
    "good": "#1B6E40",
    "goodFg": "#FFFFFF",
    "warning": "#9A6200",
    "warningFg": "#FFFFFF",
    "critical": "#B3261E",
    "criticalFg": "#FFFFFF",
    "focusRing": "#25706A"
  }
} as const;

export const darkColor = {
  "$type": "color",
  "bg": "#161412",
  "bgRaised": "#211E1B",
  "fg": "#F2EFEA",
  "fgMuted": "#B3ABA0",
  "border": "#6B655D",
  "accent": "#63ABA5",
  "accentHover": "#96CBC7",
  "accentSubtle": "#1E2A29",
  "accentFg": "#0F2E2C",
  "good": "#6FCF97",
  "goodFg": "#10241A",
  "warning": "#E3AC45",
  "warningFg": "#241A05",
  "critical": "#F0857D",
  "criticalFg": "#2E0B09",
  "focusRing": "#63ABA5"
} as const;
