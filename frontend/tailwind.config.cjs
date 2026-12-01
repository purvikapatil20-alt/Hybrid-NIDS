/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './index.html',
    './src/**/*.{js,ts,jsx,tsx}',
  ],
  theme: {
    extend: {
      colors: {
        border: 'var(--border, #2B3238)',
        input: 'var(--input, #2B3238)',
        ring: 'var(--ring, #70B48A)',
        background: 'var(--background, #101214)',
        foreground: 'var(--foreground, #E8ECEF)',
        primary: 'var(--primary, #70B48A)',
        'primary-dark': 'var(--primary-dark, #5C9E7A)',
        secondary: 'var(--secondary, #1A1E22)',
        accent: 'var(--accent, #70B48A)',
        warning: 'var(--warning, #D2A638)',
        critical: 'var(--critical, #E56565)',
        informational: 'var(--informational, #4A90E2)',
        muted: 'var(--muted, #68737C)',
        'muted-2': 'var(--muted-2, #929BA3)',
        surface: 'var(--surface, #1A1E22)',
        'surface-elevated': 'var(--surface-elevated, #20252A)',
      },
    },
  },
  plugins: [],
}
