if (location.pathname === '/mission-workspace') {
  void import('./mission-workspace')
} else {
  void import('./main')
}
