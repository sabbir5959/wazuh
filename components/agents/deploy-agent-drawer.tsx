"use client";

import { useEffect, useMemo, useState } from 'react';
import { Apple, Check, Copy, Monitor, Server, WifiOff, X } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { useApi } from '@/components/soc/use-api';
import type { AgentDeployConfig } from '@/lib/wazuh/manager-client';
import { HelpTip } from '@/components/soc/help-tip';

// Used only when the manager version cannot be read (demo mode); the agent must not be newer than the manager.
const FALLBACK_VERSION = '4.9.2';

type PackageId = 'deb-amd64' | 'deb-arm64' | 'rpm-amd64' | 'rpm-arm64' | 'windows' | 'macos-intel' | 'macos-arm';
type Family = 'linux' | 'windows' | 'macos';

const PACKAGES: Array<{ id: PackageId; family: Family; label: string; detail: string }> = [
  { id: 'deb-amd64', family: 'linux', label: 'DEB amd64', detail: 'Debian, Ubuntu' },
  { id: 'deb-arm64', family: 'linux', label: 'DEB aarch64', detail: 'Debian, Ubuntu (ARM)' },
  { id: 'rpm-amd64', family: 'linux', label: 'RPM amd64', detail: 'RHEL, CentOS, Rocky, Amazon' },
  { id: 'rpm-arm64', family: 'linux', label: 'RPM aarch64', detail: 'RHEL, CentOS, Rocky (ARM)' },
  { id: 'windows', family: 'windows', label: 'MSI 32/64 bits', detail: 'Windows 7+ / Server 2008+' },
  { id: 'macos-intel', family: 'macos', label: 'Intel', detail: 'macOS 10.15+' },
  { id: 'macos-arm', family: 'macos', label: 'Apple silicon', detail: 'macOS 11+' }
];

const FAMILIES: Array<{ id: Family; label: string; icon: LucideIcon }> = [
  { id: 'linux', label: 'Linux', icon: Server },
  { id: 'windows', label: 'Windows', icon: Monitor },
  { id: 'macos', label: 'macOS', icon: Apple }
];

// Inputs end up inside a shell command the operator runs as root, so only allow safe characters.
const ADDRESS_PATTERN = /^[A-Za-z0-9.:\-[\]]+$/;
const NAME_PATTERN = /^[A-Za-z0-9._-]+$/;
const VERSION_PATTERN = /^\d+\.\d+\.\d+$/;

function packageFile(id: PackageId, version: string) {
  const base = `https://packages.wazuh.com/${version.split('.')[0]}.x`;
  switch (id) {
    case 'deb-amd64': return { url: `${base}/apt/pool/main/w/wazuh-agent/wazuh-agent_${version}-1_amd64.deb`, file: `wazuh-agent_${version}-1_amd64.deb` };
    case 'deb-arm64': return { url: `${base}/apt/pool/main/w/wazuh-agent/wazuh-agent_${version}-1_arm64.deb`, file: `wazuh-agent_${version}-1_arm64.deb` };
    case 'rpm-amd64': return { url: `${base}/yum/wazuh-agent-${version}-1.x86_64.rpm`, file: `wazuh-agent-${version}-1.x86_64.rpm` };
    case 'rpm-arm64': return { url: `${base}/yum/wazuh-agent-${version}-1.aarch64.rpm`, file: `wazuh-agent-${version}-1.aarch64.rpm` };
    case 'windows': return { url: `${base}/windows/wazuh-agent-${version}-1.msi`, file: 'wazuh-agent' };
    case 'macos-intel': return { url: `${base}/macos/wazuh-agent-${version}-1.intel64.pkg`, file: 'wazuh-agent.pkg' };
    case 'macos-arm': return { url: `${base}/macos/wazuh-agent-${version}-1.arm64.pkg`, file: 'wazuh-agent.pkg' };
  }
}

function buildCommands(id: PackageId, version: string, address: string, name: string, groups: string[]) {
  const { url, file } = packageFile(id, version);
  const vars = [`WAZUH_MANAGER='${address}'`];
  if (groups.length) vars.push(`WAZUH_AGENT_GROUP='${groups.join(',')}'`);
  if (name) vars.push(`WAZUH_AGENT_NAME='${name}'`);
  const env = vars.join(' ');

  if (id.startsWith('deb')) {
    return {
      install: `wget ${url} && sudo ${env} dpkg -i ./${file}`,
      start: 'sudo systemctl daemon-reload\nsudo systemctl enable wazuh-agent\nsudo systemctl start wazuh-agent',
      installNote: 'Run as a user with sudo rights on the endpoint.'
    };
  }
  if (id.startsWith('rpm')) {
    return {
      install: `curl -o ${file} ${url} && sudo ${env} rpm -ihv ${file}`,
      start: 'sudo systemctl daemon-reload\nsudo systemctl enable wazuh-agent\nsudo systemctl start wazuh-agent',
      installNote: 'Run as a user with sudo rights on the endpoint.'
    };
  }
  if (id === 'windows') {
    return {
      install: `Invoke-WebRequest -Uri ${url} -OutFile $env:tmp\\${file}; msiexec.exe /i $env:tmp\\${file} /q ${env}`,
      start: 'NET START WazuhSvc',
      installNote: 'Run in PowerShell as Administrator.'
    };
  }
  return {
    install: `curl -so ${file} ${url} && echo "${vars.join(' && ')}" > /tmp/wazuh_envs && sudo installer -pkg ./${file} -target /`,
    start: 'sudo /Library/Ossec/bin/wazuh-control start',
    installNote: 'Run in Terminal with an administrator account.'
  };
}

function Step({ index, title, children }: { index: number; title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-white/10 bg-white/[0.02] p-4">
      <div className="mb-3 flex items-center gap-3">
        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-brand-500 text-sm font-semibold text-[#ffffff]">{index}</span>
        <h4 className="text-base font-semibold text-white">{title}</h4>
      </div>
      {children}
    </section>
  );
}

function CommandBlock({ command }: { command: string }) {
  const [copied, setCopied] = useState(false);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard can be blocked on plain-HTTP origins; the command stays selectable.
    }
  };

  return (
    <div className="relative rounded-md border border-white/10 bg-slate-950/70">
      <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all p-4 pr-24 font-mono text-sm leading-6 text-slate-200">{command}</pre>
      <button
        type="button"
        onClick={copy}
        className="absolute right-2 top-2 inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-surface px-2.5 py-1.5 text-sm text-slate-200 hover:border-brand-500/40"
      >
        {copied ? <Check className="h-3.5 w-3.5 text-emerald-300" /> : <Copy className="h-3.5 w-3.5" />}
        {copied ? 'Copied' : 'Copy'}
      </button>
    </div>
  );
}

const INPUT = 'w-full rounded-md border border-white/10 bg-white/[0.03] px-3 py-2.5 text-sm text-white outline-none focus:border-brand-500/50';

export function DeployAgentDrawer({ onClose }: { onClose: () => void }) {
  const config = useApi<AgentDeployConfig>('/api/agents/deploy', 0);
  const [packageId, setPackageId] = useState<PackageId | null>(null);
  const [address, setAddress] = useState('');
  const [version, setVersion] = useState('');
  const [name, setName] = useState('');
  const [groups, setGroups] = useState<string[]>(['default']);

  useEffect(() => {
    if (!config.data) return;
    setAddress((current) => current || config.data?.serverAddress || '');
    setVersion((current) => current || config.data?.managerVersion || FALLBACK_VERSION);
    setGroups((current) => current.filter((group) => config.data?.groups.includes(group)));
  }, [config.data]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const errors = {
    address: address && !ADDRESS_PATTERN.test(address) ? 'Use a hostname or IP address only.' : !address ? 'Required.' : '',
    name: name && !NAME_PATTERN.test(name) ? 'Letters, numbers, dot, dash and underscore only.' : '',
    version: !VERSION_PATTERN.test(version) ? 'Use a version like 4.9.2.' : ''
  };
  const ready = packageId && !errors.address && !errors.name && !errors.version;
  const commands = useMemo(
    () => (ready && packageId ? buildCommands(packageId, version, address, name, groups) : null),
    [ready, packageId, version, address, name, groups]
  );

  const toggleGroup = (group: string) =>
    setGroups((current) => current.includes(group) ? current.filter((item) => item !== group) : [...current, group]);

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm" onClick={onClose}>
      <aside className="flex h-full w-full max-w-[760px] flex-col border-l border-white/10 bg-surface shadow-panel" onClick={(event) => event.stopPropagation()} role="dialog" aria-label="Deploy new agent">
        <div className="flex items-start justify-between gap-4 border-b border-white/10 p-5">
          <div>
            <div className="text-sm text-brand-300">Agents</div>
            <h3 className="mt-1 flex items-center gap-2 text-base font-semibold text-white">Deploy new agent<HelpTip text="Generate the install command for an endpoint. The agent enrolls itself with the manager once it starts." /></h3>
          </div>
          <button type="button" onClick={onClose} className="rounded-md border border-white/10 bg-white/[0.03] p-2 text-slate-200 hover:bg-white/[0.06]" aria-label="Close deploy agent">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="min-h-0 flex-1 space-y-4 overflow-auto p-5">
          {config.data && config.data.status !== 'connected' ? (
            <div className="flex items-start gap-3 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200">
              <WifiOff className="mt-0.5 h-4 w-4 shrink-0" />
              <div>{config.data.message}. Manager version and groups could not be loaded — check the agent version below before running the command.</div>
            </div>
          ) : null}

          <Step index={1} title="Select the package to download and install on your system">
            <div className="grid gap-3 md:grid-cols-3">
              {FAMILIES.map((family) => {
                const Icon = family.icon;
                return (
                  <div key={family.id} className="rounded-md border border-white/10 bg-white/[0.02] p-3">
                    <div className="mb-2 flex items-center gap-2 text-sm font-medium text-white">
                      <Icon className="h-4 w-4 text-brand-300" />
                      {family.label}
                    </div>
                    <div className="space-y-1.5">
                      {PACKAGES.filter((item) => item.family === family.id).map((item) => {
                        const active = packageId === item.id;
                        return (
                          <button
                            key={item.id}
                            type="button"
                            onClick={() => setPackageId(item.id)}
                            aria-pressed={active}
                            className={`flex w-full items-start gap-2 rounded-md border px-2.5 py-2 text-left transition ${active ? 'border-brand-500/50 bg-brand-500/10' : 'border-transparent hover:border-white/10 hover:bg-white/[0.03]'}`}
                          >
                            <span className={`mt-1 h-3 w-3 shrink-0 rounded-full border ${active ? 'border-brand-500 bg-brand-500' : 'border-slate-500'}`} />
                            <span>
                              <span className="block text-sm text-slate-200">{item.label}</span>
                              <span className="block text-sm text-slate-500">{item.detail}</span>
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </Step>

          <Step index={2} title="Server address">
            <p className="mb-2 text-sm text-slate-500">Hostname or IP the agent uses to reach the Wazuh manager (ports 1514 and 1515).</p>
            <input value={address} onChange={(event) => setAddress(event.target.value.trim())} placeholder="wazuh.local" className={INPUT} />
            {errors.address && address ? <div className="mt-1.5 text-sm text-red-300">{errors.address}</div> : null}
          </Step>

          <Step index={3} title="Optional settings">
            <div className="grid gap-4 md:grid-cols-2">
              <label className="block">
                <span className="mb-1.5 block text-sm text-slate-400">Agent name</span>
                <input value={name} onChange={(event) => setName(event.target.value.trim())} placeholder="Defaults to the hostname" className={INPUT} />
                {errors.name ? <span className="mt-1.5 block text-sm text-red-300">{errors.name}</span> : null}
              </label>
              <label className="block">
                <span className="mb-1.5 block text-sm text-slate-400">Agent version {config.data?.managerVersion ? '(matches manager)' : ''}</span>
                <input value={version} onChange={(event) => setVersion(event.target.value.trim())} className={INPUT} />
                {errors.version ? <span className="mt-1.5 block text-sm text-red-300">{errors.version}</span> : null}
              </label>
            </div>
            <div className="mt-4">
              <div className="mb-1.5 text-sm text-slate-400">Groups</div>
              <div className="flex flex-wrap gap-2">
                {(config.data?.groups ?? ['default']).map((group) => {
                  const active = groups.includes(group);
                  return (
                    <button
                      key={group}
                      type="button"
                      onClick={() => toggleGroup(group)}
                      aria-pressed={active}
                      className={`rounded border px-3 py-1 text-sm transition ${active ? 'border-brand-500/40 bg-brand-500/10 text-brand-200' : 'border-white/10 bg-white/[0.03] text-slate-400 hover:text-slate-200'}`}
                    >
                      {group}
                    </button>
                  );
                })}
              </div>
            </div>
          </Step>

          <Step index={4} title="Run the following commands to download and install the agent">
            {commands ? (
              <>
                <p className="mb-2 text-sm text-slate-500">{commands.installNote}</p>
                <CommandBlock command={commands.install} />
              </>
            ) : (
              <p className="text-sm text-slate-500">{packageId ? 'Fix the fields above to generate the command.' : 'Select a package in step 1 to generate the command.'}</p>
            )}
          </Step>

          <Step index={5} title="Start the agent">
            {commands ? <CommandBlock command={commands.start} /> : <p className="text-sm text-slate-500">Available after the install command is generated.</p>}
            <p className="mt-3 text-sm text-slate-500">The new agent appears in the inventory within a minute of starting. Refresh the Agents page to see it.</p>
          </Step>
        </div>
      </aside>
    </div>
  );
}
