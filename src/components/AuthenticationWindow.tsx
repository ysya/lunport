import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";
import { Eye, EyeOff, KeyRound, ShieldCheck } from "lucide-react";
import { DecisionLayout } from "@/components/app/DecisionLayout";

import type { AuthRequest } from "@/bindings/AuthRequest";
import { armAfterDelay } from "@/lib/hostkey";
import {
  authRemaining,
  encodeGrantAnswer,
  grantAnswerReady,
  grantFields,
  grantMaxMinutes,
  oneLine,
  receiveAuthQuestion,
  sampleClock,
  takeAuthAnswer,
  type ClockSample,
} from "@/lib/mcp-flow";
import {
  followAuthentication,
  resolveAuthentication,
  type AuthenticationSnapshot,
} from "@/lib/authentication";
import { revealHidden } from "@/lib/reveal-hidden";
import { askedBy, unreviewedNote } from "@/lib/ai-asker";
import { useApplyTheme } from "@/lib/theme";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

export type AuthenticationCardViewProps = {
  request: AuthRequest;
  busy: boolean;
  armed: boolean;
  remainingMs: number;
  answer: string;
  abandoned?: boolean;
  error?: string | null;
  onChange: (value: string) => void;
  onAnswer: (value: string | null) => void;
};

export function AuthenticationCardView({
  request, busy, armed, remainingMs, answer, abandoned = false, error, onChange, onAnswer,
}: AuthenticationCardViewProps) {
  const cancel = useRef<HTMLButtonElement>(null);
  const justification = useRef<HTMLTextAreaElement>(null);
  const answerId = useId();
  const minutesId = useId();
  const [shown, setShown] = useState(false);
  // A grant question is Lunport's own, not a server's prompt: it gets the Request-a-grant form.
  const grant = request.kind === "grant" ? request.grant : null;
  const isGrant = grant !== null;
  const isSudo = request.kind === "sudo";
  // An AI client's request: who asked, and what then runs unreviewed in Auto-log.
  const unreviewed = request.ai && unreviewedNote(request.ai, isGrant ? "grant" : "question");
  useEffect(() => { setShown(false); }, [request.id]);
  useEffect(() => { (isGrant ? justification.current : cancel.current)?.focus(); }, [request.id, isGrant]);
  const expired = remainingMs <= 0;
  const inactive = expired || abandoned;
  const maxMinutes = grantMaxMinutes(grant);
  const cannotSubmit = busy || !armed || inactive || (isGrant && !grantAnswerReady(answer, maxMinutes));
  const fields = grantFields(answer);
  // An AI client's suggestion is marked as the client's for as long as the field still holds it.
  const suggested = grant?.suggested ?? null;
  const suggestedBy = request.ai ? `Suggested by ${revealHidden(request.ai.client)}` : null;
  const justificationSuggested = suggestedBy !== null && suggested?.justification != null && fields.justification === suggested.justification;
  const minutesSuggested = suggestedBy !== null && suggested?.minutes != null && fields.minutes === String(suggested.minutes);
  const remembered = grant?.justification ?? null;
  const offerRemembered = suggested?.justification != null && remembered !== null && fields.justification !== remembered;
  const answerLabel = isSudo ? "Sudo password" : request.kind === "password" ? "Password" : request.kind === "passphrase" ? "Key passphrase" : "Authentication answer";
  const seconds = Math.ceil(Math.max(0, remainingMs) / 1000);
  const meta = seconds >= 60 ? `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s` : `${seconds}s`;
  const submitOnEnter = (event: KeyboardEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    if (!event.nativeEvent.isComposing && !cannotSubmit) onAnswer(answer);
  };
  const over = (
    <p role="alert" className={busy ? "text-muted-foreground" : "text-destructive"}>
      {expired ? "This question expired. Previous input was cleared. Start a fresh connection request to retry."
        : busy ? (isGrant ? "Request sent. Lunport is requesting the grant…" : "Answer cleared. Waiting for the server…")
        : "This answer was abandoned. Previous input was cleared. Start a fresh connection request to retry."}
    </p>
  );

  return (
    <DecisionLayout
      title={isGrant ? "Request a grant" : isSudo ? "Sudo authorization" : request.sign_in_to === "database" ? "Database sign-in" : "SSH authentication"}
      icon={isGrant ? <ShieldCheck className="size-5" /> : <KeyRound className="size-5" />}
      meta={meta}
      actions={<>
        <Button autoFocus={!isGrant} ref={cancel} variant="outline" disabled={busy} onClick={() => onAnswer(null)}>Cancel</Button>
        <Button disabled={cannotSubmit} onClick={() => onAnswer(answer)}>
          {busy ? (isGrant ? "Requesting…" : "Sending…") : isGrant ? "Request" : "Submit"}
        </Button>
      </>}
      response={isGrant ? (
      <section aria-label="Grant request" className="space-y-2 text-xs">
        {inactive ? over : (
          <>
          <div className="space-y-1">
            <Label htmlFor={answerId}>Justification</Label>
            {/* Wraps, so that a long justification is seen whole before it is sent; it stays one line. */}
            <Textarea
              id={answerId}
              ref={justification}
              aria-label="Justification"
              rows={2}
              className="min-h-0 resize-none"
              value={fields.justification}
              autoFocus
              autoComplete="off"
              maxLength={512}
              disabled={busy}
              onChange={event => onChange(encodeGrantAnswer(fields.minutes, oneLine(event.target.value)))}
              onKeyDown={submitOnEnter}
            />
            {justificationSuggested && <p className="text-muted-foreground">{suggestedBy}</p>}
            {offerRemembered && (
              <Button variant="link" size="sm" className="h-auto p-0 text-xs" disabled={busy}
                onClick={() => onChange(encodeGrantAnswer(fields.minutes, remembered))}>Use my last justification</Button>
            )}
          </div>
          <div className="space-y-1">
            <Label htmlFor={minutesId}>Duration (minutes)</Label>
            <Input
              id={minutesId}
              aria-label="Duration (minutes)"
              type="number"
              inputMode="numeric"
              min={1}
              max={maxMinutes}
              step={1}
              className="w-28"
              value={fields.minutes}
              disabled={busy}
              onChange={event => onChange(encodeGrantAnswer(event.target.value, fields.justification))}
              onKeyDown={submitOnEnter}
            />
            {minutesSuggested && <p className="text-muted-foreground">{suggestedBy}</p>}
            {suggested?.capped_from != null && <p className="text-muted-foreground">Capped at {maxMinutes} minutes, the entitlement’s maximum.</p>}
            {grant?.max_minutes == null && <p className="text-muted-foreground">The entitlement’s maximum is unknown; Lunport allows up to {maxMinutes} minutes.</p>}
          </div>
          <p className="text-muted-foreground">Requested as you through Privileged Access Manager, for at most what the entitlement allows. The justification is kept for next time.</p>
          </>
        )}
        {error && <p role="alert" className="text-destructive">{error}</p>}
      </section>
      ) : (
      <section aria-label="Authentication response" className="space-y-2 text-xs">
        {inactive ? over : (
          <>
          <Label htmlFor={answerId}>{answerLabel}</Label>
          <div className="flex gap-2">
          <Input
            id={answerId}
            aria-label={answerLabel}
            type={request.echo || shown ? "text" : "password"}
            value={answer}
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="off"
            spellCheck={false}
            disabled={busy}
            onChange={event => onChange(event.target.value)}
            onKeyDown={submitOnEnter}
          />
          {!request.echo && <Button variant="outline" size="icon" aria-label={shown ? "Hide answer" : "Show answer"} aria-pressed={shown} disabled={busy} onClick={() => setShown(value => !value)}>{shown ? <EyeOff className="size-4" /> : <Eye className="size-4" />}</Button>}
          </div>
          {request.database ? <p className="text-muted-foreground">Lunport keeps this password until it quits. To save it, edit the database.</p>
            : request.kind === "password" && <p className="text-muted-foreground">Used for this connection only. Save a password for this device in the host’s settings.</p>}
          {isSudo && <p className="text-muted-foreground">Used for this sudo command only. Lunport does not save or share it with the AI client.</p>}
          </>
        )}
        {error && <p role="alert" className="text-destructive">{error}</p>}
      </section>
      )}
    >
        {request.ai && (
          <section aria-label="AI request" className="space-y-1 text-xs leading-relaxed">
            <p className="text-muted-foreground">{askedBy(request.ai)}</p>
            {unreviewed && <p className="font-medium">{unreviewed}</p>}
          </section>
        )}
        {isGrant ? (
          <section aria-label="Grant context" className="space-y-1 text-sm">
            <p>{revealHidden(request.text)}</p>
            {request.hop && <p className="break-all font-mono text-xs text-muted-foreground">{revealHidden(request.hop.alias)} · {revealHidden(request.hop.user)}@{revealHidden(request.hop.hostname)}:{request.hop.port}</p>}
          </section>
        ) : (
          <>
          <section aria-label="Connection context" className="space-y-1 text-sm">
            {request.database ? (
              <>
                <p className="font-medium">{revealHidden(request.database.name)}</p>
                <p className="break-all font-mono text-xs text-muted-foreground">{revealHidden(request.database.address)}{request.database.via != null && ` via ${revealHidden(request.database.via)}`}</p>
              </>
            ) : request.hop ? (
              <>
                <p className="font-medium">{revealHidden(request.hop.alias)}</p>
                <p className="break-all font-mono text-xs text-muted-foreground">{revealHidden(request.hop.user)}@{revealHidden(request.hop.hostname)}:{request.hop.port}</p>
              </>
            ) : <p>Server context: Unknown</p>}
          </section>
          <div>
            <p className="mb-1 text-muted-foreground">{isSudo ? "Sudo request" : `Server prompt · ${revealHidden(request.kind)}`}</p>
            <pre className="whitespace-pre-wrap break-all font-sans">{revealHidden(request.text)}</pre>
          </div>
          </>
        )}
        <details className="text-xs text-muted-foreground">
          <summary className="cursor-pointer">Connection details</summary>
          <div className="mt-2 space-y-1 break-all font-mono">
            <p>Request: {revealHidden(request.request_id)}</p>
            <p>Question: {revealHidden(request.id)}</p>
            {request.hop && <p>Host ID: {revealHidden(request.hop.host_id)}</p>}
          </div>
        </details>
    </DecisionLayout>
  );
}

/** Native window keys this by question ID so a new challenge starts with no old input. */
export function AuthenticationCard({ request, receivedAt, onResolve = resolveAuthentication }: {
  request: AuthRequest;
  receivedAt?: ClockSample;
  onResolve?: (requestId: string, value: string | null) => Promise<void>;
}) {
  const initialReceipt = useRef(receivedAt ?? sampleClock()).current;
  const receipt = receivedAt ?? initialReceipt;
  const [state, setState] = useState(() => receiveAuthQuestion(request, receipt));
  const stateRef = useRef(state);
  stateRef.current = state;
  const [now, setNow] = useState(sampleClock);
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const answering = useRef(false);

  useEffect(() => armAfterDelay(() => setArmed(true)), []);
  useEffect(() => {
    setState(previous => receiveAuthQuestion(request, receipt, previous));
  }, [request, receipt.wall, receipt.monotonic]);
  useEffect(() => {
    const timer = setInterval(() => {
      const clock = sampleClock();
      setNow(clock);
      if (authRemaining(stateRef.current, clock) === 0) {
        setState(previous => ({ ...previous, answer: "", abandoned: true }));
      }
    }, 100);
    return () => {
      clearInterval(timer);
      stateRef.current.answer = "";
    };
  }, []);

  const answer = async (value: string | null) => {
    if (answering.current) return;
    const current = stateRef.current;
    if (value !== null && (!armed || current.abandoned || authRemaining(current, sampleClock()) === 0)) return;
    // Consume only the current input, and clear before crossing IPC. Errors never include its value.
    const submitted = value === null ? null : takeAuthAnswer(current, sampleClock());
    current.answer = "";
    current.abandoned = true;
    setState({ ...current });
    answering.current = true;
    setBusy(true);
    setError(null);
    try {
      await onResolve(current.request.id, submitted);
    } catch {
      setError("Could not submit this question. Input was cleared; start a fresh connection request.");
    } finally {
      answering.current = false;
      setBusy(false);
    }
  };

  return (
    <AuthenticationCardView
      request={state.request}
      busy={busy}
      armed={armed}
      remainingMs={authRemaining(state, now)}
      answer={state.answer}
      abandoned={state.abandoned}
      error={error}
      onChange={value => {
        if (!stateRef.current.abandoned && authRemaining(stateRef.current, sampleClock()) > 0) {
          setState(previous => ({ ...previous, answer: value }));
        }
      }}
      onAnswer={value => void answer(value)}
    />
  );
}

export default function AuthenticationWindow() {
  useApplyTheme();
  const [pending, setPending] = useState<AuthenticationSnapshot[]>([]);
  const [error, setError] = useState(false);
  useEffect(() => followAuthentication(list => {
    setError(false);
    setPending(list);
  }, () => setError(true)), []);
  const question = pending[0];
  return question ? (
    <AuthenticationCard key={question.request.id} request={question.request} receivedAt={question.receivedAt} />
  ) : (
    <div className="app-shell flex h-full items-center justify-center p-5 text-center text-sm text-muted-foreground">
      {error ? "Authentication questions are unavailable. Close this window and start a fresh connection." : "Waiting for an authentication question…"}
    </div>
  );
}
