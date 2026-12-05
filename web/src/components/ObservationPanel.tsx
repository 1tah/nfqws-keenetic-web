import { useEffect, useRef, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Paper,
  Stack,
  TextField,
  Typography,
} from '@mui/material';

import { baseUrl } from '@/api/baseUrl';

import { useAppStore } from '@/store/useAppStore';

import { useTranslation } from '@/hooks/useTranslation';

import type { ConnectionPreset } from '@/utils/routingProfiles';

type Observation = {
  phase:
    | 'starting'
    | 'observing'
    | 'restoring'
    | 'finished'
    | 'error'
    | 'recovery_failed';
  mode: 'temporary' | 'existing';
  domain: string;
  ip: string;
  client: string;
  preset: ConnectionPreset;
  startedAt: number;
  endsAt: number | null;
  restored: boolean;
  reason?:
    | 'completed'
    | 'stopped'
    | 'size_limit'
    | 'worker_error'
    | 'log_changed'
    | 'process_changed'
    | 'external_restart'
    | 'external_stop'
    | 'watchdog'
    | 'manual_recovery';
  errorMessage?: string;
  result: {
    packets: number;
    hostnamePackets: number;
    profiles: Record<string, number>;
    actions: Record<string, number>;
    verdicts: { pass: number; modified: number; drop: number };
    errors: number;
    events: {
      at: number;
      direction: 'in' | 'out';
      client: string;
      hostnameConfirmed: boolean;
      profile: number | null;
      actions: string[];
      verdict: 'pass' | 'modified' | 'drop';
      interface: string;
    }[];
  };
};
type ObserverReply = {
  status: number;
  capability: {
    available: boolean;
    reason?:
      | 'platform'
      | 'root_required'
      | 'one_process_required'
      | 'unsupported_launch'
      | 'tools'
      | 'unsupported_log';
    mode?: 'temporary' | 'existing';
  };
  clientIp: string;
  busy?: boolean;
  observation: Observation | null;
};

export function ObservationPanel({
  domain,
  ip,
  preset,
}: {
  domain: string;
  ip: string;
  preset: ConnectionPreset;
}) {
  const { t } = useTranslation();
  const [reply, setReply] = useState<ObserverReply>();
  const [client, setClient] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [now, setNow] = useState(Date.now());
  const requestBusy = useRef(false);
  const clientInitialized = useRef(false);
  const observation = reply?.observation;
  const active =
    !!observation &&
    ['starting', 'observing', 'restoring'].includes(observation.phase);

  useEffect(() => {
    let disposed = false;
    let inFlight = false;
    const poll = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const response = await fetch(`${baseUrl}/index.php`, {
          method: 'POST',
          credentials: 'same-origin',
          body: new URLSearchParams({ cmd: 'observe_status' }),
          signal: AbortSignal.timeout(8000),
        });
        if (response.status === 401) useAppStore.getState().setAuth(false);
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const data = (await response.json()) as ObserverReply;
        if (!disposed) {
          setReply(data);
          if (!clientInitialized.current) {
            setClient(data.clientIp);
            clientInitialized.current = true;
          }
          setNow(Date.now());
        }
      } catch (failure) {
        if (!disposed)
          setError(
            failure instanceof Error
              ? failure.message
              : t('observe.requestError'),
          );
      } finally {
        inFlight = false;
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 1500);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, [t]);

  const command = async (
    cmd: 'observe_start' | 'observe_stop' | 'observe_recover',
  ) => {
    if (requestBusy.current) return;
    requestBusy.current = true;
    setLoading(true);
    setError('');
    try {
      const response = await fetch(`${baseUrl}/index.php`, {
        method: 'POST',
        credentials: 'same-origin',
        body: new URLSearchParams({
          cmd,
          domain,
          ip,
          client: client.trim(),
          preset,
        }),
        signal: AbortSignal.timeout(15000),
      });
      if (response.status === 401) useAppStore.getState().setAuth(false);
      const data = (await response.json()) as ObserverReply & {
        message?: string;
      };
      if (!response.ok || data.status !== 0)
        throw new Error(data.message || `HTTP ${response.status}`);
      setReply(data);
      setNow(Date.now());
    } catch (failure) {
      setError(
        failure instanceof Error ? failure.message : t('observe.requestError'),
      );
    } finally {
      setLoading(false);
      requestBusy.current = false;
    }
  };

  return (
    <Paper variant="outlined" sx={{ p: 2 }}>
      <Stack spacing={1.5}>
        <Typography variant="h6">{t('observe.title')}</Typography>
        <Typography variant="body2" color="text.secondary">
          {t('observe.intro')}
        </Typography>
        {reply?.capability.available ? (
          <Alert severity="info">
            {t(
              reply.capability.mode === 'existing'
                ? 'observe.passiveNote'
                : 'observe.restartNote',
            )}
          </Alert>
        ) : (
          reply && (
            <Alert severity="warning">
              {t('observe.unavailable')}{' '}
              {t(`observe.cap_${reply.capability.reason ?? 'platform'}`)}
            </Alert>
          )
        )}
        <Stack
          direction={{ xs: 'column', sm: 'row' }}
          spacing={1}
          alignItems={{ sm: 'flex-start' }}
        >
          <TextField
            size="small"
            label={t('observe.client')}
            value={client}
            onChange={(event) => setClient(event.target.value)}
            disabled={active || loading}
            helperText={t('observe.clientHelp')}
            sx={{ flex: 1 }}
          />
          <Button
            variant="contained"
            disabled={
              !domain ||
              !ip ||
              !reply?.capability.available ||
              reply.busy ||
              active ||
              loading ||
              observation?.phase === 'recovery_failed'
            }
            onClick={() => {
              void command('observe_start');
            }}
          >
            {loading ? (
              <CircularProgress size={18} color="inherit" />
            ) : (
              t('observe.start')
            )}
          </Button>
          {active && (
            <Button
              disabled={loading || observation?.phase === 'restoring'}
              onClick={() => {
                void command('observe_stop');
              }}
            >
              {t('observe.stop')}
            </Button>
          )}
        </Stack>
        {reply?.busy && <Alert severity="warning">{t('observe.busy')}</Alert>}
        {error && <Alert severity="error">{error}</Alert>}
        {observation && (
          <>
            <Stack direction="row" spacing={1} useFlexGap flexWrap="wrap">
              <Chip
                label={t(`observe.phase_${observation.phase}`)}
                color={
                  observation.phase === 'recovery_failed'
                    ? 'error'
                    : active
                      ? 'primary'
                      : 'default'
                }
              />
              <Chip
                variant="outlined"
                label={`${observation.domain} · ${observation.ip} · ${observation.preset === 'https' ? 'TCP' : 'UDP'} 443`}
              />
              {observation.phase === 'observing' && observation.endsAt && (
                <Chip
                  label={`${Math.max(0, Math.ceil(observation.endsAt - now / 1000))} ${t('observe.seconds')}`}
                />
              )}
            </Stack>
            {observation.phase === 'observing' && (
              <Alert severity="info">{t('observe.openSite')}</Alert>
            )}
            {observation.phase === 'finished' && (
              <Typography variant="body2" color="text.secondary">
                {t(`observe.reason_${observation.reason ?? 'completed'}`)}{' '}
                {observation.restored ? t('observe.restored') : ''}
              </Typography>
            )}
            {observation.errorMessage && (
              <Alert severity="error">{observation.errorMessage}</Alert>
            )}
            {observation.phase === 'recovery_failed' && (
              <Alert severity="error">
                {t('observe.recoveryFailed')}{' '}
                <Box component="code">/opt/etc/init.d/S51nfqws2 restart</Box>
                <Box sx={{ mt: 1 }}>
                  <Button
                    color="error"
                    variant="outlined"
                    disabled={loading}
                    onClick={() => {
                      void command('observe_recover');
                    }}
                  >
                    {t('observe.recover')}
                  </Button>
                </Box>
              </Alert>
            )}
            <Stack direction="row" spacing={1} useFlexGap flexWrap="wrap">
              <Chip
                label={`${t('observe.queuePackets')}: ${observation.result.packets}`}
                color={observation.result.packets ? 'success' : 'default'}
              />
              <Chip
                label={`${t('observe.hostnamePackets')}: ${observation.result.hostnamePackets}`}
                color={
                  observation.result.hostnamePackets ? 'success' : 'default'
                }
              />
              <Chip
                label={`${t('observe.profiles')}: ${
                  Object.keys(observation.result.profiles)
                    .map((n) => `#${n}`)
                    .join(', ') || '—'
                }`}
              />
              <Chip
                label={`${t('observe.lua')}: ${Object.values(observation.result.actions).reduce((total, count) => total + count, 0)}`}
              />
            </Stack>
            {observation.result.packets > 0 &&
              observation.result.hostnamePackets === 0 && (
                <Alert severity="warning">{t('observe.ipOnly')}</Alert>
              )}
            {observation.phase === 'finished' &&
              !observation.result.packets && (
                <Alert severity="info">{t('observe.noPackets')}</Alert>
              )}
            {!!observation.result.errors && (
              <Alert severity="warning">
                {t('observe.luaErrors')}: {observation.result.errors}
              </Alert>
            )}
            {!!observation.result.events.length && (
              <Box component="details">
                <Typography component="summary" sx={{ cursor: 'pointer' }}>
                  {t('observe.events')}
                </Typography>
                <Stack spacing={1} sx={{ mt: 1 }}>
                  {observation.result.events
                    .slice()
                    .reverse()
                    .map((event, index) => (
                      <Box
                        key={index}
                        sx={{
                          borderTop: '1px solid',
                          borderColor: 'divider',
                          pt: 1,
                        }}
                      >
                        <Typography variant="body2">
                          {new Date(event.at * 1000).toLocaleTimeString()} ·{' '}
                          {event.client} ·{' '}
                          {event.direction === 'out' ? '→' : '←'}{' '}
                          {event.interface} ·{' '}
                          {event.profile === null ? '—' : `#${event.profile}`} ·{' '}
                          {t(`observe.verdict_${event.verdict}`)}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          {event.actions.join(', ') || t('observe.noLua')}
                          {' · '}
                          {t(
                            event.hostnameConfirmed
                              ? 'observe.hostYes'
                              : 'observe.hostNo',
                          )}
                        </Typography>
                      </Box>
                    ))}
                </Stack>
              </Box>
            )}
            <Typography variant="caption" color="text.secondary">
              {t('observe.evidenceNote')}
            </Typography>
          </>
        )}
      </Stack>
    </Paper>
  );
}
