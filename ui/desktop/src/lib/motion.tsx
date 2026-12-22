// SPDX-License-Identifier: MIT

/**
 * Small motion helpers on the Web Animations API. CSS animations and transitions restart or get
 * dropped when React moves a keyed node, so re-sorted rows would replay or snap. These only run
 * on mount and on a real value or position change, and do nothing under reduced motion.
 */
import { useLayoutEffect, useRef, type HTMLAttributes, type RefObject } from "react";

const TIMING: KeyframeAnimationOptions = { duration: 450, easing: "cubic-bezier(0.22, 1, 0.36, 1)" };

function canAnimate(el: Element): boolean {
  return (
    typeof el.animate === "function" &&
    !window.matchMedia?.("(prefers-reduced-motion: reduce)").matches
  );
}

interface GrowProps extends HTMLAttributes<HTMLElement> {
  as?: "div" | "span";
  dimension: "width" | "height" | "flexGrow";
  value: string | number;
  /** Where the entrance starts. Omit for no entrance, only changes. */
  from?: string | number;
}

/**
 * An element whose `dimension` eases to each new `value`. Widths grow from the inline start on
 * their own, so this needs no direction handling.
 */
export function Grow({ as = "div", dimension, value, from, style, ...props }: GrowProps) {
  const ref = useRef<HTMLDivElement>(null);
  const previous = useRef(from);

  useLayoutEffect(() => {
    const el = ref.current;
    const start = previous.current;
    previous.current = value;
    if (el && start !== undefined && start !== value && canAnimate(el)) {
      el.animate([{ [dimension]: start }, { [dimension]: value }], TIMING);
    }
  }, [dimension, value]);

  const Tag = as as "div";
  return <Tag ref={ref} style={{ ...style, [dimension]: value }} {...props} />;
}

/**
 * Slides `[data-flip-key]` descendants of the returned ref from their old position to their new
 * one, and fades in those that join an already visible list. The container must be positioned
 * (`relative`) so that positions are measured against it, not against the scrolled page.
 */
export function useFlip<T extends HTMLElement>(): RefObject<T | null> {
  const ref = useRef<T>(null);
  const tops = useRef(new Map<string, number>());

  useLayoutEffect(() => {
    const previous = tops.current;
    const next = new Map<string, number>();
    ref.current?.querySelectorAll<HTMLElement>("[data-flip-key]").forEach((el) => {
      const key = el.dataset.flipKey!;
      const top = el.offsetTop;
      next.set(key, top);
      if (previous.size === 0 || !canAnimate(el)) return;
      const before = previous.get(key);
      if (before === undefined) {
        el.animate([{ opacity: 0 }, { opacity: 1 }], TIMING);
      } else if (before !== top) {
        el.animate(
          [{ transform: `translateY(${before - top}px)` }, { transform: "translateY(0)" }],
          TIMING
        );
      }
    });
    tops.current = next;
  });

  return ref;
}
