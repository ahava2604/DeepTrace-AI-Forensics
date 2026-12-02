import React, { useEffect, useState } from 'react';
import { LandingPage } from './components/LandingPage.tsx';
import { WorkspaceDashboard } from './components/WorkspaceDashboard.tsx';
import { AuthProvider } from './contexts/AuthContext.tsx';

export default function App() {
  const [view, setView] = useState<'landing' | 'workspace'>('landing');
  const [isDark, setIsDark] = useState<boolean>(true);
  const [presetUrl, setPresetUrl] = useState<string | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [isDark]);

  const handleOpenWorkspace = (url?: string) => {
    if (url) {
      setPresetUrl(url);
    }
    setView('workspace');
  };

  return (
    <AuthProvider>
      {view === 'landing' ? (
        <LandingPage
          onOpenWorkspace={handleOpenWorkspace}
          isDark={isDark}
          onToggleTheme={() => setIsDark((d) => !d)}
        />
      ) : (
        <WorkspaceDashboard
          onBackToLanding={() => setView('landing')}
          isDark={isDark}
          onToggleTheme={() => setIsDark((d) => !d)}
          initialUrl={presetUrl}
          onConsumeInitialUrl={() => setPresetUrl(null)}
        />
      )}
    </AuthProvider>
  );
}
