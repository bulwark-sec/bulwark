import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

// Self-hosted variable fonts (work offline in the Tauri desktop build).
// 'Geist Variable' / 'Geist Mono Variable' are the CSS family names.
import '@fontsource-variable/geist'
import '@fontsource-variable/geist-mono'

import './index.css'
import App from './App.tsx'
import { BootGate } from '@/components/BootGate'

const queryClient = new QueryClient()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <BootGate>
          <App />
        </BootGate>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
)
