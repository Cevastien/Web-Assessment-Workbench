"use client";

import { Children, isValidElement, type ReactNode, type CSSProperties } from "react";
import { Select } from "radix-ui";
import { Check, ChevronDown, ChevronUp } from "lucide-react";

type Option = { value?: string | number; children?: ReactNode; disabled?: boolean };
type Props = {
  children: ReactNode;
  value: string | number;
  onValueChange: (value: string) => void;
  className?: string;
  style?: CSSProperties;
  id?: string;
  name?: string;
  title?: string;
  disabled?: boolean;
  required?: boolean;
  "aria-label"?: string;
  "aria-describedby"?: string;
};

/** One keyboard-accessible select presentation for filters and forms. */
export function WorkbenchSelect({ children, value, onValueChange, className = "", style, id, name, title, disabled, required, ...aria }: Props) {
  const empty = "__workbench_empty__";
  const options = Children.toArray(children).filter(isValidElement<Option>);
  // Native <option> semantics: absent value means its visible text, not an empty choice.
  const optionValue=(option:typeof options[number])=>String(option.props.value??(typeof option.props.children==="string"||typeof option.props.children==="number"?option.props.children:""));
  const selected = String(value) || empty;
  return <Select.Root value={selected} onValueChange={next => onValueChange(next === empty ? "" : next)} name={name} disabled={disabled} required={required}>
    <Select.Trigger onClick={event => event.preventDefault()} id={id} title={title} style={style} className={`workbench-select ${className}`} {...aria}>
      <Select.Value placeholder="Choose an option" />
      <Select.Icon><ChevronDown size={16} /></Select.Icon>
    </Select.Trigger>
    <Select.Portal><Select.Content className="workbench-select-menu" position="popper" sideOffset={6} collisionPadding={12}>
      <Select.ScrollUpButton className="workbench-select-scroll"><ChevronUp size={16} /></Select.ScrollUpButton>
      <Select.Viewport>{options.map((option, index) => <Select.Item key={option.key ?? index} value={optionValue(option) || empty} disabled={option.props.disabled} className="workbench-select-option">
        <Select.ItemText>{option.props.children}</Select.ItemText><Select.ItemIndicator><Check size={15} /></Select.ItemIndicator>
      </Select.Item>)}</Select.Viewport>
      <Select.ScrollDownButton className="workbench-select-scroll"><ChevronDown size={16} /></Select.ScrollDownButton>
    </Select.Content></Select.Portal>
  </Select.Root>;
}
