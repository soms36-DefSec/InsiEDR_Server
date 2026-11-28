import React from 'react';
import { AppProviders } from './providers';
import { AppRouter } from './router';

// One shared dashboard for everyone (F6): no login, no roles. Access is limited at the network
// level by the nginx DASHBOARD_ALLOW_CIDRS allow-list.
export const App: React.FC = () => (
  <AppProviders>
    <AppRouter />
  </AppProviders>
);

export default App;
