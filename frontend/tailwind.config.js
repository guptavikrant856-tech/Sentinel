/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        paper: "#F3F5F8",
        surface: "#FFFFFF",
        sunken: "#F8F9FB",
        line: "#DCE2EA",
        "line-strong": "#C3CCD8",
        ink: "#17212C",
        muted: "#586575",
        faint: "#8793A3",
        brand: { DEFAULT: "#1B5EBF", dark: "#144A99", soft: "#E8F0FB" },
        crit: { DEFAULT: "#B3261E", soft: "#FBEAE8" },
        warn: { DEFAULT: "#935700", soft: "#FCF0DA" },
        ok: { DEFAULT: "#17734A", soft: "#E3F3EA" },
        info: { DEFAULT: "#35506E", soft: "#E9EEF4" },
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "monospace"],
      },
      fontSize: { xs: ["12px", "16px"], sm: ["13px", "18px"], base: ["14px", "20px"] },
      borderRadius: { DEFAULT: "6px", lg: "8px" },
    },
  },
  plugins: [],
};
