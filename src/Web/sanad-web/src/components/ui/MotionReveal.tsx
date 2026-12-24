"use client";

import React, { useEffect, useRef, useState } from "react";

interface MotionRevealProps {
  children: React.ReactNode;
  className?: string;
  delayMs?: number;
  /** Set true for above-the-fold Hero content so LCP renders at opacity:1 immediately with zero paint delay */
  immediate?: boolean;
}

/**
 * Lightweight IntersectionObserver scroll reveal using strictly GPU-composited properties
 * (transform + opacity) to protect LCP, INP, and CLS across desktop and mobile.
 */
export function MotionReveal({
  children,
  className = "",
  delayMs = 0,
  immediate = false,
}: MotionRevealProps) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [visible, setVisible] = useState(immediate);

  useEffect(() => {
    if (immediate) return;
    const el = ref.current;
    if (!el || typeof IntersectionObserver === "undefined") {
      setVisible(true);
      return;
    }

    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) {
          setVisible(true);
          observer.disconnect();
        }
      },
      { rootMargin: "0px 0px -48px 0px", threshold: 0.08 }
    );

    observer.observe(el);
    return () => observer.disconnect();
  }, [immediate]);

  return (
    <div
      ref={ref}
      className={`sanad-reveal ${visible ? "sanad-reveal-visible" : ""} ${className}`}
      style={delayMs > 0 ? { transitionDelay: `${delayMs}ms` } : undefined}
    >
      {children}
    </div>
  );
}
