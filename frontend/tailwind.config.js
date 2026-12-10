/** Palette from Doc 04 (UI/UX brief). */
module.exports = {
  content: ['./app/**/*.{js,jsx}', './components/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        bg: '#0F172A',
        surface: '#1E293B',
        accent: '#3B82F6',
        critical: '#EF4444',
        high: '#F97316',
        medium: '#EAB308',
        low: '#38BDF8',
        info: '#94A3B8',
        ok: '#10B981',
      },
      fontFamily: {
        sans: ['var(--font-inter)', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['var(--font-mono)', 'ui-monospace', 'monospace'],
      },
    },
  },
  plugins: [],
};
