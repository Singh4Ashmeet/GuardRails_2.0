/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        risk: {
          red: "#EF4444",
          orange: "#F97316",
          green: "#10B981",
          blue: "#3B82F6",
          gray: "#6B7280"
        }
      },
      fontFamily: {
        sans: ["Space Grotesk", "IBM Plex Sans", "Segoe UI", "sans-serif"],
        mono: ["IBM Plex Mono", "Fira Code", "monospace"]
      },
      boxShadow: {
        panel: "0 20px 80px rgba(15, 23, 42, 0.18)"
      }
    }
  },
  plugins: []
};
