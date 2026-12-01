import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { RouterProvider } from 'react-router/dom'

import { QueryProvider } from './api/QueryProvider'
import { AuthProvider } from './features/auth/AuthProvider'
import { LiveUpdates } from './features/live/LiveUpdates'
import './index.css'
import { createAppRouter } from './router'

const container = document.getElementById('root')
if (!container) throw new Error('Root element #root not found')

createRoot(container).render(
  <StrictMode>
    <QueryProvider>
      <AuthProvider>
        <LiveUpdates />
        <RouterProvider router={createAppRouter()} />
      </AuthProvider>
    </QueryProvider>
  </StrictMode>,
)
