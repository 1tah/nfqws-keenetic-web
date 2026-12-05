import { createFileRoute } from '@tanstack/react-router';

import { App } from '@/components/App';
import { RoutingMap } from '@/components/RoutingMap';

export const Route = createFileRoute('/routing')({
  component: () => (
    <App hideFiles>
      <RoutingMap />
    </App>
  ),
});
