import type { ReactNode } from "react";

function Art({
  id,
  bg,
  dot,
  children,
}: {
  id: string;
  bg: string;
  dot: string;
  children: ReactNode;
}) {
  return (
    <svg
      viewBox="0 0 460 176"
      aria-hidden="true"
      fill="none"
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ background: bg }}
    >
      <pattern id={id} width="16" height="16" patternUnits="userSpaceOnUse">
        <circle cx="8" cy="8" r="1.2" fill={dot} />
      </pattern>
      <rect width="460" height="176" fill={`url(#${id})`} />
      {children}
    </svg>
  );
}

export function ArenaArt() {
  return (
    <Art id="arena-dots" bg="#e8faf1" dot="#9bd9bc">
      <path
        fill="#fff"
        stroke="#059669"
        strokeWidth="3"
        d="M104 38q0-16 16-16h128q16 0 16 16v58q0 16-16 16H148l-26 22v-22h-2q-16 0-16-16z"
      />
      <path
        stroke="#a7f3d0"
        strokeWidth="7"
        d="M126 46h104M126 64h62M126 82h48"
      />
      <path
        fill="#059669"
        stroke="#e8faf1"
        strokeWidth="4"
        d="M208 72q0-16 16-16h116q16 0 16 16v52q0 16-16 16h-4v18l-22-18h-90q-16 0-16-16z"
      />
      <path
        stroke="#d1fae5"
        strokeWidth="6"
        d="M232 80h96M232 98h72M232 116h86"
      />
    </Art>
  );
}

export function AgentArt() {
  const nodes = "M96 44h.1M96 132h.1M364 44h.1M364 132h.1";
  return (
    <Art id="agent-dots" bg="#f3efff" dot="#c4b5fd">
      <path
        stroke="#a78bfa"
        strokeWidth="2.5"
        d="M96 44h54l44 44h72l44-44h54M96 132h54l44-44M266 88l44 44h54"
      />
      <path stroke="#8b5cf6" strokeWidth="48" d={nodes} />
      <path stroke="#fff" strokeWidth="44" d={nodes} />
      <path
        stroke="#6d28d9"
        strokeWidth="2.5"
        d="M86 36l8 8-8 8M99 52h9M361 33a8 8 0 1 0 .1 0M367 47l7 7M88 121h11l5 5v17H88zM92 132h8M92 137h8M367 120l-11 14h8l-3 10 11-14h-8z"
      />
      <path
        fill="#7c3aed"
        d="M230 36l40 16v34c0 26-17 43-40 54-23-11-40-28-40-54V52z"
      />
      <path stroke="#fff" strokeWidth="7" d="M213 87l12 12 23-25" />
    </Art>
  );
}
