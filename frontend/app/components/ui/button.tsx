import type { ButtonHTMLAttributes } from "react";

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "outline" | "secondary";
  size?: "default" | "icon";
};

export function Button({
  variant = "primary",
  size = "default",
  className = "",
  type = "button",
  ...props
}: ButtonProps) {
  return <button
    type={type}
    className={`ui-button ui-button-${variant} ui-button-${size} ${className}`.trim()}
    {...props}
  />;
}
