import React from 'react';

interface PhishGuardLogoProps {
  size?: number;
  showText?: boolean;
  subtitle?: string;
}

export function PhishGuardLogo({
  size = 34,
  showText = true,
  subtitle,
}: PhishGuardLogoProps) {
  return (
    <div className="flex items-center gap-3 select-none">
      <svg
        width={size}
        height={size}
        viewBox="0 0 40 40"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0"
      >
        <defs>
          <linearGradient id="pgShieldGrad" x1="4" y1="4" x2="36" y2="36" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#00D4FF" />
            <stop offset="100%" stopColor="#7957FF" />
          </linearGradient>
        </defs>
        <path
          d="M20 3.5L33.5 8.8V19.6C33.5 27.6 27.7 34.4 20 36.8C12.3 34.4 6.5 27.6 6.5 19.6V8.8L20 3.5Z"
          fill="#0B1020"
          stroke="url(#pgShieldGrad)"
          strokeWidth="2.2"
        />
        <circle cx="20" cy="19.5" r="7.5" stroke="#00D4FF" strokeWidth="1.5" strokeOpacity="0.65" />
        <path
          d="M20 12V19.5L25.5 15.5"
          stroke="#00D4FF"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <circle cx="20" cy="19.5" r="2.2" fill="#7957FF" />
      </svg>
      {showText && (
        <div className="leading-tight">
          <div className="font-display font-bold text-base tracking-tight text-slate-950 dark:text-[#F5F7FF]">
            PhishGuard <span className="text-[#00A3CC] dark:text-[#00D4FF]">AI</span>
          </div>
          {subtitle && (
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              {subtitle}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
