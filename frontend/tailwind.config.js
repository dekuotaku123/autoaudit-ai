/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        border: "hsl(var(--border))",
        input: "hsl(var(--input))",
        ring: "hsl(var(--ring))",
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        primary: { DEFAULT: "hsl(var(--primary))", foreground: "hsl(var(--primary-foreground))" },
        muted: { DEFAULT: "hsl(var(--muted))", foreground: "hsl(var(--muted-foreground))" },
        accent: { DEFAULT: "hsl(var(--accent))", foreground: "hsl(var(--accent-foreground))" },
        card: { DEFAULT: "hsl(var(--card))", foreground: "hsl(var(--card-foreground))" },
        destructive: { DEFAULT: "hsl(var(--destructive))", foreground: "hsl(var(--destructive-foreground))" },
        // Fixed neon palette (same in both themes)
        lime: { DEFAULT: "#c6f432", deep: "#7fa30d" },
        cyan: { DEFAULT: "#22e5f0" },
        pink: { DEFAULT: "#ff2e88" },
        grape: { DEFAULT: "#8b3dff" },
        ink: { DEFAULT: "#0b0b12", 2: "#14141d", 3: "#1c1c28" },
      },
      borderRadius: { lg: "0.875rem", md: "0.625rem", sm: "0.4rem" },
      fontFamily: {
        sans: ["Plus Jakarta Sans Variable", "Plus Jakarta Sans", "ui-sans-serif", "system-ui", "-apple-system", "Segoe UI", "Roboto", "sans-serif"],
        display: ["Archivo Black", "Plus Jakarta Sans Variable", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono Variable", "JetBrains Mono", "ui-monospace", "SFMono-Regular", "Consolas", "monospace"],
      },
      boxShadow: {
        brutal: "4px 4px 0 0 var(--brutal-shadow)",
        "brutal-sm": "2px 2px 0 0 var(--brutal-shadow)",
        "brutal-lg": "6px 6px 0 0 var(--brutal-shadow)",
        "glow-lime": "0 0 0 1px rgba(198,244,50,.5), 0 0 28px -4px rgba(198,244,50,.45)",
        "glow-grape": "0 0 0 1px rgba(139,61,255,.6), 0 0 32px -4px rgba(139,61,255,.6)",
      },
      keyframes: {
        "dash-flow": { to: { strokeDashoffset: "-20" } },
        wiggle: { "0%,100%": { transform: "rotate(var(--r,0deg))" }, "50%": { transform: "rotate(calc(var(--r,0deg) + 3deg)) translateY(-3px)" } },
      },
      animation: {
        "dash-flow": "dash-flow 1s linear infinite",
        wiggle: "wiggle 5s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};
