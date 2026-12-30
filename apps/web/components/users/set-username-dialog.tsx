'use client';

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Loader2 } from 'lucide-react';
import { usersApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { useToast } from '@/hooks/use-toast';

/** The rule the server applies (apps/api/src/auth/username.ts); shown before asking. */
const USERNAME_RULE = /^[A-Za-z0-9@.+_-]{3,150}$/;

/**
 * A Platform Admin sets someone's sign-in name (0.323, §343). The server asks
 * for a fresh confirmation (permissions.change), which the step-up
 * interceptor answers, checks the rule and uniqueness, and audits it.
 */
export function SetUsernameDialog({
  person, onClose, onSaved,
}: {
  person: { id: string; username?: string | null; label: string } | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [value, setValue] = useState<string | null>(null);
  const current = value ?? person?.username ?? '';
  const valid = USERNAME_RULE.test(current.trim());

  const save = useMutation({
    mutationFn: () => usersApi.setUsername(person!.id, current.trim()),
    onSuccess: () => {
      toast({ title: 'Username changed' });
      setValue(null);
      onSaved();
      onClose();
    },
    onError: (e: { response?: { data?: { message?: string } } }) =>
      toast({ title: 'Could not change the username', description: e.response?.data?.message, variant: 'destructive' }),
  });

  return (
    <Dialog open={!!person} onOpenChange={(o) => { if (!o) { setValue(null); onClose(); } }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Change username</DialogTitle>
          <DialogDescription>
            {person ? `The name ${person.label} signs in with. Their email address keeps working for sign-in too.` : ''}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-2">
          <Label htmlFor="set-username">Username</Label>
          <Input
            id="set-username"
            value={current}
            autoCapitalize="none"
            spellCheck={false}
            onChange={(e) => setValue(e.target.value)}
            aria-describedby="set-username-rule"
            aria-invalid={current && !valid ? true : undefined}
          />
          <p id="set-username-rule" className="text-xs text-muted-foreground">
            3 to 150 letters, digits or @ . + _ -, not case-sensitive. You will be asked to confirm it is you.
          </p>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => { setValue(null); onClose(); }}>Cancel</Button>
          <Button disabled={!valid || save.isPending} onClick={() => save.mutate()}>
            {save.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Save
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
