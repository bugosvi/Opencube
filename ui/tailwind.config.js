/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        oc: {
          canvas: '#0b111e',
          panel: '#111927',
          card: '#162032',
          elevated: '#1b273d',
          border: '#1f2d42',
          borderHover: '#2b3e5b',
          accent: '#0ea5e9',
          accentStrong: '#0284c7',
        },
      },
    },
  },
  plugins: [],
};
