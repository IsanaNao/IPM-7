// Argos-Logo: Schild mit Auge. Gleiche Grafik wie public/favicon.svg.
export default function Logo({ size = 28 }) {
  return (
    <svg className="logo" width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
      <path d="M32 4 L55 12 V30 C55 45 45 55 32 60 C19 55 9 45 9 30 V12 Z"
            fill="#16314a" stroke="#2fb7a1" strokeWidth="4" strokeLinejoin="round" />
      <path d="M15 32 C21 23 26 20 32 20 C38 20 43 23 49 32 C43 41 38 44 32 44 C26 44 21 41 15 32 Z" fill="#ffffff" />
      <circle cx="32" cy="32" r="8.5" fill="#1f6fb2" />
      <circle cx="32" cy="32" r="4.2" fill="#0d1b2a" />
      <circle cx="34.6" cy="29.4" r="1.6" fill="#ffffff" opacity="0.85" />
    </svg>
  )
}
