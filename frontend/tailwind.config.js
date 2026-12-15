/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./app/**/*.{js,ts,jsx,tsx,mdx}", "./components/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        border: "var(--border)", input: "var(--border-strong)", ring: "var(--accent)",
        background: "var(--bg)", foreground: "var(--text)",
        primary: { DEFAULT: "var(--accent)", foreground: "var(--on-accent)" },
        secondary: { DEFAULT: "var(--surface-2)", foreground: "var(--text)" },
        destructive: { DEFAULT: "var(--err)", foreground: "#ffffff" },
        muted: { DEFAULT: "var(--surface-2)", foreground: "var(--text-muted)" },
        accent: { DEFAULT: "var(--accent-soft)", foreground: "var(--text)" },
        popover: { DEFAULT: "var(--surface)", foreground: "var(--text)" },
        card: { DEFAULT: "var(--surface)", foreground: "var(--text)" },
      },
      borderRadius: {
        lg: "var(--radius)", md: "calc(var(--radius) - 2px)", sm: "calc(var(--radius) - 4px)",
      },
    },
  },
  plugins: [],
};
