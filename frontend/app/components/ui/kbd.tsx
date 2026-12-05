import type { HTMLAttributes } from "react";

export function Kbd({ className = "", ...props }: HTMLAttributes<HTMLElement>) {
  return <kbd className={`kbd ${className}`.trim()} {...props} />;
}
