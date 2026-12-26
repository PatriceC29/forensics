import { QueryClientProvider } from '@tanstack/react-query'
import { queryClient } from './api/queryClient'
import { AppShell } from './components/layout/AppShell'

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AppShell />
    </QueryClientProvider>
  )
}

export default App
