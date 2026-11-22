/**
 * sentry-dep-vscode - VS Code extension for Sentry Dep
 *
 * This extension imports the core analysis library from the parent
 * sentry-dep project and exposes it through VS Code commands and
 * a tree view.
 */

import * as vscode from 'vscode';
import type {
  AnalysisResult,
  DependencyInfo,
  RiskEntry,
  UpgradeSuggestion,
  CVEInfo,
  LicenseConflict,
} from '../../dist/core/index.js';
import {
  analyzeProject,
  detectAndParseManifest,
  loadRiskDatabase,
} from '../../dist/core/index.js';

// ---------------------------------------------------------------------------
// Tree view item types
// ---------------------------------------------------------------------------

interface SentryDepTreeItem extends vscode.TreeItem {
  data?: unknown;
}

class DependencyTreeItem implements SentryDepTreeItem {
  label: string;
  description: string;
  tooltip: string;
  collapsibleState: vscode.TreeItemCollapsibleState;
  iconPath?: vscode.ThemeIcon | vscode.Uri | { light: vscode.Uri; dark: vscode.Uri };
  contextValue: string;
  data: DependencyInfo;

  constructor(dep: DependencyInfo) {
    this.label = dep.name;
    this.description = `${dep.version}${dep.latestVersion ? ` → ${dep.latestVersion}` : ''}`;
    this.tooltip = this.buildTooltip(dep);
    this.collapsibleState = vscode.TreeItemCollapsibleState.None;
    this.contextValue = 'dependency';
    this.data = dep;

    if (dep.isOutdated) {
      this.iconPath = new vscode.ThemeIcon('arrow-up');
    } else if (dep.riskLevel && dep.riskLevel !== 'none') {
      this.iconPath = new vscode.ThemeIcon('warning', getRiskColor(dep.riskLevel));
    } else if (dep.cves && dep.cves.length > 0) {
      this.iconPath = new vscode.ThemeIcon('error');
    } else {
      this.iconPath = new vscode.ThemeIcon('pass');
    }
  }

  private buildTooltip(dep: DependencyInfo): string {
    const parts: string[] = [`${dep.name}@${dep.version}`];
    if (dep.latestVersion) {
      parts.push(`Latest: ${dep.latestVersion}`);
    }
    if (dep.isOutdated) {
      parts.push('Outdated');
    }
    if (dep.riskLevel && dep.riskLevel !== 'none') {
      parts.push(`Risk: ${dep.riskLevel}`);
    }
    if (dep.cves && dep.cves.length > 0) {
      parts.push(`${dep.cves.length} CVE(s)`);
    }
    return parts.join(' | ');
  }
}

class RiskTreeItem implements SentryDepTreeItem {
  label: string;
  description: string;
  tooltip: string;
  collapsibleState: vscode.TreeItemCollapsibleState;
  iconPath: vscode.ThemeIcon;
  contextValue: string;
  data: RiskEntry;

  constructor(risk: RiskEntry) {
    this.label = risk.name;
    this.description = `Risky versions: ${risk.versions.join(', ')}`;
    this.tooltip = `${risk.name}\nSeverity: ${risk.severity}\nVersions: ${risk.versions.join(', ')}\nReason: ${risk.reason}`;
    this.collapsibleState = vscode.TreeItemCollapsibleState.None;
    this.iconPath = new vscode.ThemeIcon('warning', getRiskColor(risk.severity));
    this.contextValue = 'risk';
    this.data = risk;
  }
}

class UpgradeTreeItem implements SentryDepTreeItem {
  label: string;
  description: string;
  tooltip: string;
  collapsibleState: vscode.TreeItemCollapsibleState;
  iconPath: vscode.ThemeIcon;
  contextValue: string;
  data: UpgradeSuggestion;

  constructor(suggestion: UpgradeSuggestion) {
    this.label = suggestion.name;
    this.description = `${suggestion.fromVersion} → ${suggestion.toVersion}`;
    this.tooltip = `${suggestion.name}\n${suggestion.fromVersion} → ${suggestion.toVersion}\n${suggestion.reason}${suggestion.isBreaking ? '\n⚠️ Breaking change' : ''}`;
    this.collapsibleState = vscode.TreeItemCollapsibleState.None;
    this.iconPath = suggestion.isBreaking
      ? new vscode.ThemeIcon('warning')
      : new vscode.ThemeIcon('arrow-up');
    this.contextValue = 'upgrade';
    this.data = suggestion;
  }
}

class CVETreeItem implements SentryDepTreeItem {
  label: string;
  description: string;
  tooltip: string;
  collapsibleState: vscode.TreeItemCollapsibleState;
  iconPath: vscode.ThemeIcon;
  contextValue: string;
  data: CVEInfo;

  constructor(cve: CVEInfo) {
    this.label = cve.id;
    this.description = cve.severity;
    this.tooltip = `${cve.id}\nSeverity: ${cve.severity}\n${cve.summary}\n${cve.url}`;
    this.collapsibleState = vscode.TreeItemCollapsibleState.None;
    this.iconPath = new vscode.ThemeIcon('error', getRiskColor(cve.severity));
    this.contextValue = 'cve';
    this.data = cve;
  }
}

class LicenseTreeItem implements SentryDepTreeItem {
  label: string;
  description: string;
  tooltip: string;
  collapsibleState: vscode.TreeItemCollapsibleState;
  iconPath: vscode.ThemeIcon;
  contextValue: string;
  data: LicenseConflict;

  constructor(conflict: LicenseConflict) {
    this.label = conflict.license;
    this.description = 'Conflict';
    this.tooltip = `License conflict: ${conflict.license}\nReason: ${conflict.reason}`;
    this.collapsibleState = vscode.TreeItemCollapsibleState.None;
    this.iconPath = new vscode.ThemeIcon('warning');
    this.contextValue = 'license';
    this.data = conflict;
  }
}

// ---------------------------------------------------------------------------
// Tree view provider
// ---------------------------------------------------------------------------

class SentryDepTreeProvider implements vscode.TreeDataProvider<SentryDepTreeItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<
    SentryDepTreeItem | undefined | null | void
  >();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private result: AnalysisResult | null = null;

  refresh(result: AnalysisResult) {
    this.result = result;
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element: SentryDepTreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(element?: SentryDepTreeItem): Promise<SentryDepTreeItem[]> {
    if (!this.result) {
      return [
        {
          label: 'No analysis results',
          description: 'Run "Sentry Dep: Analyze Dependencies" to get started',
          tooltip: 'No analysis has been performed yet.',
          collapsibleState: vscode.TreeItemCollapsibleState.None,
          contextValue: 'empty',
          data: null,
        } as SentryDepTreeItem,
      ];
    }

    const items: SentryDepTreeItem[] = [];

    // Dependencies
    for (const dep of this.result.dependencies) {
      items.push(new DependencyTreeItem(dep));
    }

    // Risky versions
    for (const risk of this.result.riskyVersions) {
      items.push(new RiskTreeItem(risk));
    }

    // Upgrade suggestions
    for (const suggestion of this.result.upgradePlan) {
      items.push(new UpgradeTreeItem(suggestion));
    }

    // CVEs
    for (const cve of this.result.cves) {
      items.push(new CVETreeItem(cve));
    }

    // License conflicts
    for (const conflict of this.result.licenseSummary.conflicts) {
      items.push(new LicenseTreeItem(conflict));
    }

    if (items.length === 0) {
      items.push({
        label: 'No issues found',
        description: 'All dependencies look healthy',
        tooltip: 'No issues detected.',
        collapsibleState: vscode.TreeItemCollapsibleState.None,
        contextValue: 'clean',
        data: null,
      } as SentryDepTreeItem);
    }

    return items;
  }

  get resultData(): AnalysisResult | null {
    return this.result;
  }
}

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

function getRiskColor(severity: string): vscode.ThemeColor {
  switch (severity) {
    case 'critical':
      return new vscode.ThemeColor('notifications.errorForeground');
    case 'high':
      return new vscode.ThemeColor('notificationsWarning.foreground');
    case 'medium':
      return new vscode.ThemeColor('notificationsInfo.foreground');
    default:
      return new vscode.ThemeColor('editor.foreground');
  }
}

// ---------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------

async function runAnalysis(context: vscode.ExtensionContext): Promise<AnalysisResult> {
  const workspaceFolders = vscode.workspace.workspaceFolders;
  if (!workspaceFolders || workspaceFolders.length === 0) {
    throw new Error('No workspace folder open');
  }

  const projectPath = workspaceFolders[0].uri.fsPath;

  // Read configuration
  const config = vscode.workspace.getConfiguration('sentry-dep');
  const riskDbPath = config.get<string>('riskDbPath') || '';
  const cacheDir = config.get<string>('cacheDir') || projectPath;
  const skipNetwork = config.get<boolean>('skipNetwork') || false;

  // Parse manifest
  const manifest = detectAndParseManifest(projectPath);
  if (!manifest) {
    throw new Error(
      `No supported manifest found in ${projectPath}. ` +
      'Expected package.json, requirements.txt, or pyproject.toml.',
    );
  }

  // Load risk database
  let riskDb: { entries: RiskEntry[]; lastUpdated: string } = { entries: [], lastUpdated: new Date().toISOString() };
  if (riskDbPath) {
    try {
      riskDb = await loadRiskDatabase(riskDbPath);
    } catch {
      // Fall back to empty DB
    }
  }

  // Run analysis
  return analyzeProject(manifest, riskDb, { cacheDir, skipNetwork });
}

// ---------------------------------------------------------------------------
// Activation
// ---------------------------------------------------------------------------

export function activate(context: vscode.ExtensionContext) {
  const treeProvider = new SentryDepTreeProvider();
  const treeView = vscode.window.createTreeView('sentry-dep.results', {
    treeDataProvider: treeProvider,
  });

  // Analyze command
  const analyzeCmd = vscode.commands.registerCommand('sentry-dep.analyze', async () => {
    const statusBar = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Left,
      100,
    );
    statusBar.text = '$(sync~spin) Sentry Dep: Analyzing...';
    statusBar.show();

    try {
      const result = await runAnalysis(context);
      treeProvider.refresh(result);
      statusBar.text = `$(check) Sentry Dep: ${result.summary.totalDependencies} dependencies analyzed`;
      vscode.window.showInformationMessage(
        `Sentry Dep: Analyzed ${result.summary.totalDependencies} dependencies. ` +
        `${result.summary.outdatedCount} outdated, ${result.summary.riskyCount} risky, ` +
        `${result.summary.cveCount} CVEs, ${result.summary.licenseConflictCount} license conflicts.`,
      );
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Unknown error';
      statusBar.text = `$(error) Sentry Dep: Analysis failed`;
      vscode.window.showErrorMessage(`Sentry Dep: ${message}`);
    } finally {
      setTimeout(() => statusBar.hide(), 3000);
    }
  });

  // Analyze workspace command (same as analyze, but explicitly targets workspace)
  const analyzeWorkspaceCmd = vscode.commands.registerCommand(
    'sentry-dep.analyzeWorkspace',
    async () => {
      const statusBar = vscode.window.createStatusBarItem(
        vscode.StatusBarAlignment.Left,
        100,
      );
      statusBar.text = '$(sync~spin) Sentry Dep: Analyzing workspace...';
      statusBar.show();

      try {
        const result = await runAnalysis(context);
        treeProvider.refresh(result);
        statusBar.text = `$(check) Sentry Dep: ${result.summary.totalDependencies} dependencies analyzed`;
        vscode.window.showInformationMessage(
          `Sentry Dep: Analyzed ${result.summary.totalDependencies} dependencies. ` +
          `${result.summary.outdatedCount} outdated, ${result.summary.riskyCount} risky, ` +
          `${result.summary.cveCount} CVEs, ${result.summary.licenseConflictCount} license conflicts.`,
        );
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Unknown error';
        statusBar.text = `$(error) Sentry Dep: Analysis failed`;
        vscode.window.showErrorMessage(`Sentry Dep: ${message}`);
      } finally {
        setTimeout(() => statusBar.hide(), 3000);
      }
    },
  );

  // Refresh command
  const refreshCmd = vscode.commands.registerCommand('sentry-dep.refresh', async () => {
    if (treeProvider.resultData) {
      vscode.window.showInformationMessage('Sentry Dep: Results already loaded. Run "Analyze Dependencies" to re-scan.');
      return;
    }
    await vscode.commands.executeCommand('sentry-dep.analyze');
  });

  context.subscriptions.push(
    analyzeCmd,
    analyzeWorkspaceCmd,
    refreshCmd,
    treeView,
  );
}

export function deactivate() {}
