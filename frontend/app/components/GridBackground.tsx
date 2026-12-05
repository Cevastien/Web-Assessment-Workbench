"use client";

import { useEffect, useRef } from "react";

export function GridBackground() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const parent = canvas?.parentElement;
    const context = canvas?.getContext("2d");
    if (!canvas || !parent || !context) return;

    const cell = 32;
    const draw = () => {
      const { width, height } = parent.getBoundingClientRect();
      const ratio = window.devicePixelRatio || 1;
      canvas.width = Math.round(width * ratio);
      canvas.height = Math.round(height * ratio);
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
      context.clearRect(0, 0, width, height);
      context.strokeStyle = getComputedStyle(document.documentElement).getPropertyValue("--grid-line").trim();
      context.lineWidth = 1;

      const columns = Math.ceil(width / cell);
      const rows = Math.ceil(height / cell);
      for (let column = 0; column < columns; column++) {
        for (let row = 0; row < rows; row++) {
          const x = (column + 0.5) / columns;
          const y = (row + 0.5) / rows;
          const dx = Math.abs(x - 0.5) * 2;
          const dy = Math.abs(y - 0.5) * 2;
          const distance = Math.max(dx, dy * 0.9) + Math.hypot(dx, dy) * 0.3;
          const edge = Math.min(1, Math.max(0, (distance - 0.55) / 0.5));
          if (Math.random() < edge * edge * 0.85 || (edge < 0.15 && Math.random() < 0.004)) {
            context.strokeRect(column * cell + 0.5, row * cell + 0.5, cell, cell);
          }
        }
      }
    };

    draw();
    const observer = new ResizeObserver(draw);
    observer.observe(parent);
    const themeObserver = new MutationObserver(draw);
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => { observer.disconnect(); themeObserver.disconnect(); };
  }, []);

  return <canvas ref={canvasRef} className="grid-bg" aria-hidden="true" />;
}
