export interface BrandMarkProps {
  size?: number;
  className?: string;
}

export function BrandMark({ size = 24, className = '' }: BrandMarkProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      {/* Outer precision chassis */}
      <rect
        x="1"
        y="1"
        width="30"
        height="30"
        rx="7"
        fill="#0e1015"
        stroke="rgba(255,255,255,0.12)"
        strokeWidth="1"
      />
      {/* Incident white ray */}
      <path
        d="M4.5 16H11.5"
        stroke="#f4f5f7"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      {/* Optical prism facet diamond */}
      <polygon
        points="16,5.5 23.5,16 16,26.5 9.5,16"
        fill="#13161d"
        stroke="#f4f5f7"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      {/* Internal prism facet line */}
      <path
        d="M16 5.5V26.5"
        stroke="rgba(255,255,255,0.22)"
        strokeWidth="1"
      />
      {/* Internal refraction beam */}
      <path
        d="M9.5 16L16 14L22.2 12.2"
        stroke="rgba(244,245,247,0.5)"
        strokeWidth="1.1"
        strokeLinecap="round"
      />
      {/* Primary refracted optical teal ray */}
      <path
        d="M21.5 12.5L27.5 10.5"
        stroke="#26b5a4"
        strokeWidth="1.7"
        strokeLinecap="round"
      />
      {/* Secondary refracted silver ray */}
      <path
        d="M21.8 18.5L27.5 21.5"
        stroke="#9ca3af"
        strokeWidth="1.25"
        strokeLinecap="round"
      />
    </svg>
  );
}
