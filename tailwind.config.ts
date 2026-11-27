import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
    "./lib/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        background: {
          DEFAULT: "#070B14",
          secondary: "#0B1120",
          tertiary: "#0F172A",
        },
        surface: {
          DEFAULT: "rgba(15, 23, 42, 0.65)",
          elevated: "rgba(22, 33, 56, 0.70)",
          hover: "rgba(30, 41, 59, 0.80)",
          card: "rgba(11, 17, 32, 0.68)",
          border: "rgba(255, 255, 255, 0.10)",
          "border-subtle": "rgba(255, 255, 255, 0.06)",
          "border-active": "rgba(34, 211, 238, 0.40)",
        },
        soc: {
          cyan: "#22D3EE",
          indigo: "#818CF8",
          emerald: "#10B981",
          amber: "#F59E0B",
          red: "#EF4444",
          slate: "#94A3B8",
        },
        security: {
          safe: "#10B981",
          low: "#22D3EE",
          medium: "#F59E0B",
          high: "#F97316",
          critical: "#EF4444",
          info: "#818CF8",
        },
        sentinel: {
          50: "#ecfeff",
          100: "#cffafe",
          200: "#a5f3fc",
          300: "#67e8f9",
          400: "#22d3ee",
          500: "#06b6d4",
          600: "#0891b2",
          700: "#0e7490",
          800: "#155e75",
          900: "#164e63",
          950: "#083344",
        },
      },
      fontFamily: {
        sans: [
          "Inter",
          "-apple-system",
          "BlinkMacSystemFont",
          "Segoe UI",
          "Roboto",
          "sans-serif",
        ],
        mono: [
          "JetBrains Mono",
          "Fira Code",
          "Cascadia Code",
          "Consolas",
          "monospace",
        ],
      },
      boxShadow: {
        glass: "0 8px 32px 0 rgba(0, 0, 0, 0.36), inset 0 1px 1px 0 rgba(255, 255, 255, 0.12)",
        "glass-elevated": "0 16px 40px -8px rgba(0, 0, 0, 0.50), inset 0 1px 1px 0 rgba(255, 255, 255, 0.18)",
        "glass-cyan": "0 0 25px -4px rgba(34, 211, 238, 0.25), inset 0 1px 1px 0 rgba(255, 255, 255, 0.2)",
        "glass-critical": "0 0 25px -4px rgba(239, 68, 68, 0.30)",
        "glass-warning": "0 0 25px -4px rgba(245, 158, 11, 0.25)",
      },
    },
  },
  plugins: [],
};
export default config;
