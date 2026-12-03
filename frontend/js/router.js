const Router = {
  routes: {
    overview: { title: 'Overview', page: () => OverviewPage },
    live: { title: 'Live Monitoring', page: () => LivePage },
    threats: { title: 'Threat Management', page: () => ThreatsPage },
    analytics: { title: 'Analytics', page: () => AnalyticsPage },
    dtcl: { title: 'DTCL Engine', page: () => DtclPage },
    dataset: { title: 'Dataset / Demo Mode', page: () => DatasetPage },
    reports: { title: 'Reports', page: () => ReportsPage },
    alerts: { title: 'Alert Detail', page: () => AlertDetailPage }, // matched as alerts/:id
  },

  currentPage: null,

  init() {
    window.addEventListener('hashchange', () => this.handle());
    this.handle();
  },

  handle() {
    if (!AppState.isAuthenticated()) return; // main.js shows login screen instead
    const hash = window.location.hash.replace(/^#\//, '') || 'overview';
    const [key, ...params] = hash.split('/');
    const route = this.routes[key] || this.routes.overview;

    if (this.currentPage && typeof this.currentPage.destroy === 'function') {
      this.currentPage.destroy();
    }

    document.querySelectorAll('.sidebar-nav a').forEach((a) => {
      a.classList.toggle('active', a.dataset.route === key);
    });
    document.getElementById('topbar-title').textContent = route.title;

    const page = route.page();
    this.currentPage = page;
    const root = document.getElementById('view-root');
    page.render(root, params);
  },
};
