import React from 'react';
import { CONTROL_INPUT_CLASS, CONTROL_SELECT_CLASS } from '../../styles/monochrome';

export type InputProps = React.InputHTMLAttributes<HTMLInputElement>;

export const Input: React.FC<InputProps> = ({ className = '', ...props }) => (
  <input className={`${CONTROL_INPUT_CLASS} ${className}`} {...props} />
);

export type SelectProps = React.SelectHTMLAttributes<HTMLSelectElement>;

export const Select: React.FC<SelectProps> = ({ className = '', children, ...props }) => (
  <select className={`${CONTROL_SELECT_CLASS} ${className}`} {...props}>
    {children}
  </select>
);
