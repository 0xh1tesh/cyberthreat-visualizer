import React from 'react';

export default function Wordmark() {
  return (
    <h1 className="wordmark" aria-label="Threat Globe">
      <svg viewBox="0 0 40 40" aria-hidden="true" fill="currentColor">
        <g transform="rotate(-27 20 20)">
          <path d="M9 12Q20 9 31 12A13.6 13.6 0 0 0 9 12Z
                   M8 14Q20 11 32 14L33.4 18Q20 15 6.6 18Z
                   M6.4 20Q20 17 33.6 20L33.2 23Q20 26 6.8 23Z
                   M7.4 25Q20 28 32.6 25L30 29Q20 32 10 29Z
                   M12.5 31.3Q20 33 27.5 31.3A13.6 13.6 0 0 1 12.5 31.3Z" />
          <path d="M6.5 16C-6 21 4.5 27 20 27S46 21 33.5 16"
            stroke="var(--color-sheet)" strokeWidth="3.7" fill="none" />
          <path d="M6.5 16C-6 21 4.5 27 20 27S46 21 33.5 16"
            stroke="currentColor" strokeWidth="1.5" fill="none" />
        </g>
        <g className="wordmark-satellite">
          <circle cx="34" cy="9" r="3.5" stroke="var(--color-sheet)" strokeWidth="1.8" />
        </g>
      </svg>
      <span>Threat <span>Globe</span></span>
    </h1>
  );
}
