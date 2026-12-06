import { Component, type ErrorInfo, type ReactNode } from 'react';
import { HashRouter, Navigate, Route, Routes } from 'react-router';

import { Shell } from './components/Shell';
import { ErrorState } from './components/ui';
import { HistoryPage } from './pages/HistoryPage';
import { HttpPage } from './pages/HttpPage';
import { LivePage } from './pages/LivePage';
import { PromptsPage } from './pages/PromptsPage';
import { RulesPage } from './pages/RulesPage';
import { SettingsPage } from './pages/SettingsPage';

/** 某一页渲染出错时只坏那一页，导航、状态指示和询问弹层照常工作。 */
class PageBoundary extends Component<{ children: ReactNode }, { error: unknown }> {
  state: { error: unknown } = { error: undefined };

  static getDerivedStateFromError(error: unknown) {
    return { error };
  }

  componentDidCatch(error: unknown, info: ErrorInfo) {
    console.error('页面渲染出错', error, info.componentStack);
  }

  render() {
    if (this.state.error !== undefined) {
      return (
        <div className="page-body">
          <ErrorState title="这一页出错了" error={this.state.error} onRetry={() => this.setState({ error: undefined })} />
        </div>
      );
    }
    return this.props.children;
  }
}

const page = (element: ReactNode) => <PageBoundary>{element}</PageBoundary>;

export function App() {
  return (
    // 用 hash 路由：打包后由 Tauri 的自定义协议提供页面，没有服务器帮忙做路径回退。
    <HashRouter>
      <Routes>
        <Route element={<Shell />}>
          <Route index element={<Navigate to="/live" replace />} />
          <Route path="/live" element={page(<LivePage />)} />
          <Route path="/prompts" element={page(<PromptsPage />)} />
          <Route path="/rules" element={page(<RulesPage />)} />
          <Route path="/history" element={page(<HistoryPage />)} />
          <Route path="/http" element={page(<HttpPage />)} />
          <Route path="/settings" element={page(<SettingsPage />)} />
          <Route path="*" element={<Navigate to="/live" replace />} />
        </Route>
      </Routes>
    </HashRouter>
  );
}
