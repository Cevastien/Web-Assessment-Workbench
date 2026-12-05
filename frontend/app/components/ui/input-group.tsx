import { forwardRef, type HTMLAttributes, type InputHTMLAttributes } from "react";

type InputGroupAddonProps = HTMLAttributes<HTMLSpanElement> & {
  align?: "inline-start" | "inline-end";
};

export function InputGroup({ className = "", ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={`input-group ${className}`.trim()} {...props} />;
}

export function InputGroupAddon({ align = "inline-start", className = "", ...props }: InputGroupAddonProps) {
  return <span className={`input-group-addon input-group-addon-${align} ${className}`.trim()} {...props} />;
}

export const InputGroupInput = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function InputGroupInput({ className = "", ...props }, ref) {
  return <input ref={ref} className={`input-group-input ${className}`.trim()} {...props} />;
});
