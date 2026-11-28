import React, { useEffect } from 'react';
import { X } from 'lucide-react';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';

export interface DrawerProps {
  isOpen: boolean;
  onClose: () => void;
  title?: React.ReactNode;
  subtitle?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
  width?: 'md' | 'lg' | 'xl' | '2xl';
}

const WIDTH_CLASSES: Record<NonNullable<DrawerProps['width']>, string> = {
  md: 'max-w-md',
  lg: 'max-w-lg',
  xl: 'max-w-xl',
  '2xl': 'max-w-2xl',
};

export const Drawer: React.FC<DrawerProps> = ({
  isOpen,
  onClose,
  title,
  subtitle,
  children,
  footer,
  width = 'xl',
}) => {
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    if (isOpen) {
      document.addEventListener('keydown', handleKeyDown);
      document.body.style.overflow = 'hidden';
    }
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      document.body.style.overflow = '';
    };
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div
        className="fixed inset-0 bg-black/30"
        onClick={onClose}
        aria-hidden="true"
      />

      <div
        role="dialog"
        aria-modal="true"
        className={`relative z-50 flex h-full w-full flex-col border-l border-neutral-300 bg-white ${WIDTH_CLASSES[width]}`}
      >
        <div className="flex shrink-0 items-start justify-between gap-3 border-b border-neutral-200 bg-white px-5 py-4">
          <div className="min-w-0 flex-1">
            {title && (
              <div className="text-base font-semibold tracking-tight text-black">
                {title}
              </div>
            )}
            {subtitle && (
              <p className="mt-0.5 truncate text-xs text-neutral-600">{subtitle}</p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className={`rounded border border-transparent p-1.5 text-neutral-600 transition-colors hover:border-neutral-300 hover:bg-neutral-100 hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
            aria-label="Close panel"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto bg-white p-5">{children}</div>

        {footer && (
          <div className="flex shrink-0 items-center justify-end gap-2.5 border-t border-neutral-200 bg-white px-5 py-3">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
};
