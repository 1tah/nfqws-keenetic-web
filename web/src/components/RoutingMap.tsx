import { useRef, useState } from 'react';
import RouteIcon from '@mui/icons-material/Route';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  GlobalStyles,
  MenuItem,
  Paper,
  Stack,
  TextField,
  Typography,
} from '@mui/material';

import { baseUrl } from '@/api/baseUrl';

import { ObservationPanel } from '@/components/ObservationPanel';

import { useAppStore } from '@/store/useAppStore';

import { useTranslation } from '@/hooks/useTranslation';

import {
  assessRoutingProfiles,
  type ConnectionPreset,
} from '@/utils/routingProfiles';

type ListResult = {
  option: string;
  source: string;
  kind: 'include' | 'exclude' | 'auto';
  matched: boolean | null;
  localExclude: boolean;
  complete: boolean;
  hits: string[];
  entries?: number;
  byIp?: Record<string, boolean | null> | null;
};
type Profile = {
  number: number;
  name: string;
  template: boolean;
  filters: string[];
  actions: string[];
  lists: ListResult[];
};
type Diagnostics = {
  demo?: boolean;
  status: number;
  domain: string;
  checkedAt: string;
  ips: string[];
  limited: boolean;
  instances: { pid: string; profiles: Profile[] }[];
  routes: {
    ip: string;
    interface: string | null;
    gateway: string | null;
    available: boolean;
    raw: string[];
  }[];
  rules4: { available: boolean; lines: string[] };
  rules6: { available: boolean; lines: string[] };
};

export function RoutingMap() {
  const { t } = useTranslation();
  const [domain, setDomain] = useState('');
  const [result, setResult] = useState<Diagnostics>();
  const [selectedIp, setSelectedIp] = useState('');
  const [preset, setPreset] = useState<ConnectionPreset>('https');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const inFlight = useRef(false);

  const check = async () => {
    if (inFlight.current) return;
    let normalized: string;
    try {
      const input = domain.trim().replace(/\.$/, '');
      // URL's hostname conversion supports IDNs, but URLs/paths/ports are not accepted.
      if (!input || /[\s/:@?#\\]/.test(input)) throw new Error();
      normalized = new URL(`https://${input}`).hostname;
      if (
        normalized.length > 253 ||
        !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(
          normalized,
        )
      )
        throw new Error();
    } catch {
      setError(t('routing.invalid'));
      return;
    }
    inFlight.current = true;
    setBusy(true);
    setError('');
    setResult(undefined);
    try {
      const response = await fetch(`${baseUrl}/index.php`, {
        method: 'POST',
        credentials: 'same-origin',
        body: new URLSearchParams({ cmd: 'routing', domain: normalized }),
        signal: AbortSignal.timeout(20000),
      });
      if (response.status === 401) useAppStore.getState().setAuth(false);
      if (!response.ok) {
        const detail: unknown = await response.json().catch(() => null);
        if (
          detail &&
          typeof detail === 'object' &&
          'error' in detail &&
          detail.error === 'routing_failed' &&
          'message' in detail &&
          typeof detail.message === 'string'
        ) {
          throw new Error(detail.message);
        }
        throw new Error(`HTTP ${response.status}`);
      }
      const data = (await response.json()) as Diagnostics;
      if (
        data.status !== 0 ||
        !Array.isArray(data.routes) ||
        !Array.isArray(data.instances)
      )
        throw new Error();
      setResult(data);
      setSelectedIp(data.ips[0] ?? '');
    } catch (failure) {
      setError(
        t('routing.failed') +
          (failure instanceof Error && failure.message
            ? ` ${failure.message}`
            : ''),
      );
    } finally {
      setBusy(false);
      inFlight.current = false;
    }
  };

  const route = result?.routes.find((item) => item.ip === selectedIp);
  const assessment = assessRoutingProfiles(
    result?.instances ?? [],
    preset,
    selectedIp,
  );
  const lists = assessment.selected.flatMap(({ profile }) => profile.lists);
  const listMatches = (list: ListResult) =>
    list.option.startsWith('ipset')
      ? (list.byIp?.[selectedIp] ?? null)
      : list.matched;
  const hits = lists.filter((list) => listMatches(list) === true).length;
  const processingLabel = assessment.selected.length
    ? assessment.selected.map(({ profile }) => `#${profile.number}`).join(', ')
    : assessment.uncertain.length
      ? t('routing.needsCheck')
      : t('routing.noProfile');

  return (
    <Box
      data-routing-page
      sx={{ width: '100%', minWidth: 0, p: { xs: 2, sm: 3 } }}
    >
      <GlobalStyles styles={{ 'html body': { overflowY: 'auto' } }} />
      <Stack spacing={2.5} sx={{ maxWidth: 1100, mx: 'auto', pb: 3 }}>
        <Box>
          <Stack direction="row" alignItems="center" spacing={1}>
            <RouteIcon color="primary" />
            <Typography variant="h5">{t('routing.title')}</Typography>
            <Chip size="small" label="Preview" variant="outlined" />
          </Stack>
          <Typography color="text.secondary" sx={{ mt: 1 }}>
            {t('routing.intro')}
          </Typography>
        </Box>
        <Alert severity="info">{t('routing.scope')}</Alert>
        <Box
          component="form"
          onSubmit={(event) => {
            event.preventDefault();
            void check();
          }}
        >
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
            <TextField
              label={t('routing.domain')}
              placeholder="youtube.com"
              value={domain}
              onChange={(event) => setDomain(event.target.value)}
              disabled={busy}
              fullWidth
              size="small"
              inputProps={{ maxLength: 253 }}
            />
            <TextField
              select
              size="small"
              label={t('routing.connection')}
              value={preset}
              onChange={(event) =>
                setPreset(event.target.value as ConnectionPreset)
              }
              disabled={busy}
              sx={{ minWidth: 220 }}
            >
              <MenuItem value="https">HTTPS / TCP 443</MenuItem>
              <MenuItem value="quic">QUIC / UDP 443</MenuItem>
            </TextField>
            <Button
              type="submit"
              variant="contained"
              disabled={busy || !domain.trim()}
              sx={{ minWidth: 170 }}
            >
              {busy ? (
                <CircularProgress size={20} color="inherit" />
              ) : (
                t('routing.check')
              )}
            </Button>
          </Stack>
        </Box>
        {error && <Alert severity="error">{error}</Alert>}
        {!result && !busy && (
          <Paper variant="outlined" sx={{ p: 4, textAlign: 'center' }}>
            <Typography color="text.secondary">{t('routing.empty')}</Typography>
          </Paper>
        )}
        {result && (
          <>
            {result.demo && (
              <Alert severity="warning">{t('routing.demo')}</Alert>
            )}
            <Stack
              direction="row"
              spacing={1}
              flexWrap="wrap"
              useFlexGap
              alignItems="center"
            >
              <Typography fontWeight={600}>{result.domain}</Typography>
              <Chip
                size="small"
                label={new Date(result.checkedAt).toLocaleString()}
              />
              <Chip size="small" label={`${result.instances.length} nfqws2`} />
            </Stack>
            {!result.ips.length && (
              <Alert severity="warning">{t('routing.noDns')}</Alert>
            )}
            {!result.instances.length && (
              <Alert severity="warning">{t('routing.noProcess')}</Alert>
            )}
            {!!assessment.uncertain.length && (
              <Alert severity="warning">{t('routing.uncertainNote')}</Alert>
            )}
            {!!result.ips.length && (
              <TextField
                select
                size="small"
                label={t('routing.address')}
                value={selectedIp}
                onChange={(event) => setSelectedIp(event.target.value)}
              >
                {result.ips.map((ip) => (
                  <MenuItem key={ip} value={ip}>
                    {ip}
                  </MenuItem>
                ))}
              </TextField>
            )}
            <Paper variant="outlined" sx={{ p: 2.5, overflowX: 'auto' }}>
              <Stack
                direction={{ xs: 'column', md: 'row' }}
                alignItems="stretch"
                spacing={1.5}
              >
                {[
                  [t('routing.router'), t('routing.unmarked')],
                  [t('routing.dns'), selectedIp || t('routing.unknown')],
                  [t('routing.lists'), `${t('routing.matches')}: ${hits}`],
                  [t('routing.processing'), processingLabel],
                  [
                    t('routing.output'),
                    route?.interface || t('routing.unknown'),
                  ],
                ].map(([title, detail], index) => (
                  <Box
                    key={title}
                    sx={{
                      display: 'flex',
                      flex: 1,
                      alignItems: 'center',
                      gap: 1.5,
                    }}
                  >
                    {index > 0 && (
                      <Typography color="primary" aria-hidden>
                        →
                      </Typography>
                    )}
                    <Box
                      sx={{
                        flex: 1,
                        p: 1.5,
                        border: '1px solid',
                        borderColor:
                          index === 3 && assessment.selected.length
                            ? 'success.main'
                            : index === 4 && route?.interface
                              ? 'primary.main'
                              : 'divider',
                        borderRadius: 2,
                        minHeight: 88,
                      }}
                    >
                      <Typography variant="body2" fontWeight={600}>
                        {title}
                      </Typography>
                      <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ overflowWrap: 'anywhere' }}
                      >
                        {detail}
                      </Typography>
                    </Box>
                  </Box>
                ))}
              </Stack>
              <Typography
                variant="caption"
                color="text.secondary"
                display="block"
                sx={{ mt: 2 }}
              >
                {t('routing.diagramNote')}
              </Typography>
            </Paper>
            <ObservationPanel
              domain={result.domain}
              ip={selectedIp}
              preset={preset}
            />
            {!!assessment.selected.length && (
              <Alert severity="success">
                {t('routing.selectedNote')}{' '}
                {assessment.selected
                  .map(({ pid, profile }) => `PID ${pid} · #${profile.number}`)
                  .join(', ')}
                . {t('routing.connectionNote')}
              </Alert>
            )}
            {!assessment.selected.length && !assessment.uncertain.length && (
              <Alert severity="info">{t('routing.noProfileNote')}</Alert>
            )}
            <Box>
              <Typography variant="h6" gutterBottom>
                {t('routing.route')}
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {t('routing.routeNote')}
              </Typography>
              <Box
                component="pre"
                sx={{
                  p: 2,
                  bgcolor: 'action.hover',
                  borderRadius: 2,
                  overflowX: 'auto',
                  fontSize: 12,
                }}
              >
                {route?.available
                  ? route.raw.join('\n')
                  : t('routing.unavailable')}
              </Box>
            </Box>
            <Box>
              <Typography variant="h6" gutterBottom>
                {t('routing.profiles')}
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                {t('routing.profileNote')}
              </Typography>
              <Stack spacing={1.5}>
                {assessment.selected.map(({ pid, profile }) => (
                  <Paper
                    key={`${pid}-${profile.number}`}
                    variant="outlined"
                    sx={{ p: 2 }}
                  >
                    <Typography fontWeight={600}>
                      PID {pid} · #{profile.number} {profile.name}
                      {profile.template ? ` (${t('routing.template')})` : ''}
                    </Typography>
                    <Box
                      component="pre"
                      sx={{
                        whiteSpace: 'pre-wrap',
                        overflowWrap: 'anywhere',
                        fontSize: 12,
                        color: 'text.secondary',
                      }}
                    >
                      {profile.filters.join('\n')}
                    </Box>
                    {!profile.lists.length && (
                      <Typography variant="body2" color="text.secondary">
                        {t('routing.noLists')}
                      </Typography>
                    )}
                    {!profile.actions.length && (
                      <Alert severity="info">{t('routing.passProfile')}</Alert>
                    )}
                    {profile.lists.map((list, index) => (
                      <Box
                        key={index}
                        sx={{
                          py: 1,
                          borderTop: '1px solid',
                          borderColor: 'divider',
                        }}
                      >
                        <Stack
                          direction="row"
                          spacing={1}
                          useFlexGap
                          flexWrap="wrap"
                          alignItems="center"
                        >
                          <Chip
                            size="small"
                            variant="outlined"
                            label={t(`routing.${list.kind}`)}
                          />
                          <Chip
                            size="small"
                            color={
                              !list.complete
                                ? 'warning'
                                : listMatches(list)
                                  ? list.kind === 'exclude'
                                    ? 'warning'
                                    : 'success'
                                  : 'default'
                            }
                            label={
                              !list.complete
                                ? t('routing.unknown')
                                : list.localExclude
                                  ? t('routing.localExclude')
                                  : listMatches(list)
                                    ? t('routing.match')
                                    : t('routing.noMatch')
                            }
                          />
                          <Typography
                            variant="caption"
                            sx={{ overflowWrap: 'anywhere' }}
                          >
                            --{list.option}={list.source}
                          </Typography>
                        </Stack>
                        {!!list.hits.length && (
                          <Typography
                            variant="caption"
                            display="block"
                            sx={{ mt: 1, overflowWrap: 'anywhere' }}
                          >
                            {list.hits
                              .filter(
                                (hit) =>
                                  !list.option.startsWith('ipset') ||
                                  hit.startsWith(`${selectedIp} ∈ `),
                              )
                              .join(' · ')}
                          </Typography>
                        )}
                      </Box>
                    ))}
                    {!!profile.actions.length && (
                      <Box component="details" sx={{ mt: 1 }}>
                        <Typography
                          component="summary"
                          variant="body2"
                          sx={{ cursor: 'pointer' }}
                        >
                          {t('routing.actions')}
                        </Typography>
                        <Box
                          component="pre"
                          sx={{
                            whiteSpace: 'pre-wrap',
                            overflowWrap: 'anywhere',
                            fontSize: 12,
                          }}
                        >
                          {profile.actions.join('\n')}
                        </Box>
                      </Box>
                    )}
                  </Paper>
                ))}
              </Stack>
            </Box>
            {!!assessment.uncertain.length && (
              <Box component="details">
                <Typography component="summary" sx={{ cursor: 'pointer' }}>
                  {t('routing.uncertainProfiles')} (
                  {assessment.uncertain.length})
                </Typography>
                <Stack spacing={1} sx={{ mt: 1 }}>
                  {assessment.uncertain.map(({ pid, profile, verdict }) => (
                    <Paper
                      key={`${pid}-${profile.number}`}
                      variant="outlined"
                      sx={{ p: 1.5 }}
                    >
                      <Typography fontWeight={600}>
                        PID {pid} · #{profile.number} {profile.name}
                      </Typography>
                      <Typography variant="body2" color="text.secondary">
                        {verdict.reasons
                          .map((reason) => t(`routing.reason_${reason}`))
                          .join('; ')}
                      </Typography>
                    </Paper>
                  ))}
                </Stack>
              </Box>
            )}
            {!!assessment.rejected.length && (
              <Box component="details">
                <Typography component="summary" sx={{ cursor: 'pointer' }}>
                  {t('routing.rejectedProfiles')} ({assessment.rejected.length})
                </Typography>
                <Stack spacing={1} sx={{ mt: 1 }}>
                  {assessment.rejected.map(({ pid, profile, verdict }) => (
                    <Paper
                      key={`${pid}-${profile.number}`}
                      variant="outlined"
                      sx={{ p: 1.5 }}
                    >
                      <Typography fontWeight={600}>
                        PID {pid} · #{profile.number} {profile.name}
                      </Typography>
                      <Typography variant="body2" color="text.secondary">
                        {verdict.reasons
                          .map((reason) => t(`routing.reason_${reason}`))
                          .join('; ')}
                      </Typography>
                    </Paper>
                  ))}
                </Stack>
              </Box>
            )}
            <Box component="details">
              <Typography component="summary" sx={{ cursor: 'pointer' }}>
                {t('routing.rules')}
              </Typography>
              <Box component="pre" sx={{ overflowX: 'auto', fontSize: 12 }}>
                IPv4{'\n'}
                {result.rules4.available
                  ? result.rules4.lines.join('\n')
                  : t('routing.unavailable')}
                {'\n\n'}IPv6{'\n'}
                {result.rules6.available
                  ? result.rules6.lines.join('\n')
                  : t('routing.unavailable')}
              </Box>
            </Box>
          </>
        )}
      </Stack>
    </Box>
  );
}
