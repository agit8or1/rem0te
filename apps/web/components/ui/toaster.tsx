'use client';

import * as React from 'react';
import {
  Toast,
  ToastClose,
  ToastDescription,
  ToastProvider,
  ToastTitle,
  ToastViewport,
} from '@/components/ui/toast';
import { useToast } from '@/hooks/use-toast';

// What a forward Tab can land on (the same notion the browser uses, closely enough).
const TABBABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function Toaster() {
  const { toasts } = useToast();
  const viewportRef = React.useRef<HTMLOListElement>(null);

  // 0.192.3 (ux.notifications-region-tab): the notifications region is the
  // last element of the page and takes focus (tabIndex -1) from F8 or a screen
  // reader's landmark navigation. Radix handles Tab only inside its list, so
  // with no toast showing, Tab from the region itself left the page for the
  // browser's address bar: VoiceOver's device-list walk heard "Address and
  // search bar" and focus was on the document (screen-reader lab run
  // 48988455576). From the empty region, Tab now goes to the page's first
  // control (Skip to content), as it would after wrapping round. With a toast
  // showing, Radix's own focus proxies are in the region and take the Tab.
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Tab' || e.shiftKey || e.altKey || e.ctrlKey || e.metaKey) return;
      const region = viewportRef.current?.parentElement;
      if (!region || document.activeElement !== region || region.querySelector(TABBABLE)) return;
      const first = Array.from(document.querySelectorAll<HTMLElement>(TABBABLE)).find((el) => !region.contains(el) && el.getClientRects().length > 0);
      if (!first) return;
      e.preventDefault();
      first.focus();
    };
    document.addEventListener('keydown', onKey, true);
    return () => document.removeEventListener('keydown', onKey, true);
  }, []);

  return (
    <ToastProvider>
      {toasts.map(function ({ id, title, description, action, ...props }) {
        return (
          <Toast key={id} {...props}>
            <div className="grid gap-1">
              {title && <ToastTitle>{title}</ToastTitle>}
              {description && (
                <ToastDescription>{description}</ToastDescription>
              )}
            </div>
            {action}
            <ToastClose />
          </Toast>
        );
      })}
      <ToastViewport ref={viewportRef} />
    </ToastProvider>
  );
}
