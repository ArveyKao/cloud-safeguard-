// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { api, setCsrf } from './api'
import { ToastProvider, duration } from './ui'
import { InboxPage } from './pages/Inbox'
import { PeoplePage } from './pages/People'
import { SettingsPage } from './pages/Settings'
import { AccountsPage } from './pages/Accounts'
import { AddAccountPage } from './pages/AddAccount'
import { LoginPage } from './pages/Login'
import { LongLivedConfirmPage } from './pages/LongLived'
import { SignInApprovalPage } from './pages/SignInApproval'
import { rememberSignIn, takeSignIn } from './App'
import { CLISignInApprovalPage } from './pages/CLISignInApproval'
import { MCPConnectApprovalPage, redirect } from './pages/MCPConnectApproval'
import type { Person } from './types'

// A fake API: routes map "METHOD /path" to a payload or a function.
type Route = unknown | ((body: unknown) => { status: number; body: unknown })
let routes: Record<string, Route> = {}
let calls: { method: string; path: string; headers: Record<string, string>; body: unknown }[] = []

function respond(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

beforeEach(() => {
  routes = {}
  calls = []
  setCsrf('csrf-1')
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit = {}) => {
    const path = String(url).replace(/^\/api\/v1/, '')
    const method = init.method ?? 'GET'
    const body = init.body ? JSON.parse(String(init.body)) : undefined
    calls.push({ method, path, headers: (init.headers ?? {}) as Record<string, string>, body })
    const route = routes[`${method} ${path.split('?')[0]}`]
    if (route === undefined) return respond(404, { error: { code: 'not_found', message: 'no route' } })
    if (typeof route === 'function') {
      const r = (route as (b: unknown) => { status: number; body: unknown })(body)
      return respond(r.status, r.body)
    }
    return respond(200, { data: route })
  }))
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  sessionStorage.clear()
})

const wrap = (node: ReactNode) => render(<ToastProvider>{node}</ToastProvider>)
const changes = () => calls.filter((c) => c.method !== 'GET')

const person: Person = {
  id: 'per_1', username: 'mei', display_name: 'Mei', status: 'active', supervisor: true,
  created_at: '2026-11-01T00:00:00Z',
}

describe('server text is shown as text', () => {
  it('does not interpret HTML in agent names or reasons', async () => {
    const evil = '<img src=x onerror="window.pwned=1">'
    routes['GET /me/requests'] = {
      items: [{ id: 'lea_1', agent_name: evil, cloud_account_id: '1', cloud_account_name: evil, resource: 'ecs',
        permission: 'write', ttl_seconds: 600, reason: evil, status: 'pending', created_at: new Date().toISOString() }],
      total: 1,
    }
    const { container } = wrap(<InboxPage person={{ ...person, supervisor: false }} onChange={() => {}} />)
    await screen.findByText(`“${evil}”`)
    expect(container.querySelectorAll('img').length).toBe(0)
    expect((window as unknown as { pwned?: number }).pwned).toBeUndefined()
  })
})

describe('approval card', () => {
  const pending = (ttl: number, lifetime: number, extra: Record<string, unknown> = {}) => {
    routes['GET /me/requests'] = {
      items: [{ id: 'lea_1', agent_name: 'a', cloud_account_id: '1', cloud_account_name: 'acct', resource: 'oss',
        permission: 'write', ttl_seconds: ttl, max_lifetime_seconds: lifetime, reason: 'r', status: 'pending',
        created_at: new Date().toISOString(), ...extra }],
      total: 1,
    }
  }
  it('leads with the whole refresh window, not the key length (issue 9)', async () => {
    pending(900, 8 * 3600)
    wrap(<InboxPage person={{ ...person, supervisor: false }} onChange={() => {}} />)
    expect((await screen.findByText('up to 8 h')).tagName).toBe('B')
    expect(screen.getByText(/in keys of 15 min/)).toBeTruthy()
  })
  it('shows only the key length when there is nothing to refresh', async () => {
    pending(900, 900)
    wrap(<InboxPage person={{ ...person, supervisor: false }} onChange={() => {}} />)
    await screen.findByText('15 min')
    expect(screen.queryByText(/up to/)).toBeNull()
  })
  it('shows the product title and notable actions for a product request', async () => {
    pending(900, 900, {
      resource: 'ec2', resource_title: 'Amazon EC2',
      notable: ['GetPasswordData', 'RunInstances'],
    })
    wrap(<InboxPage person={{ ...person, supervisor: false }} onChange={() => {}} />)
    await screen.findByText(/Amazon EC2/)
    expect(screen.getByText('(ec2)')).toBeTruthy()
    expect(screen.getByText('Includes: GetPasswordData, RunInstances')).toBeTruthy()
  })
  it('shows neither title nor notable for a hand-written resource type', async () => {
    pending(900, 900)
    wrap(<InboxPage person={{ ...person, supervisor: false }} onChange={() => {}} />)
    await screen.findByText(/OSS/)
    expect(screen.queryByText(/Includes:/)).toBeNull()
    expect(screen.queryByText(/Amazon/)).toBeNull()
  })
})

describe('CSRF token', () => {
  it('is sent on every change and never on a read', async () => {
    routes['POST /me/requests/lea_1/approve'] = { id: 'lea_1' }
    routes['GET /me/agents'] = { items: [], total: 0 }
    await api.approveRequest('lea_1')
    await api.myAgents()
    expect(calls[0].headers['X-CSRF-Token']).toBe('csrf-1')
    expect(calls[1].headers['X-CSRF-Token']).toBeUndefined()
  })

  it('is refreshed once when another tab replaced the session', async () => {
    let first = true
    routes['POST /me/requests/lea_1/approve'] = () => {
      if (first) { first = false; return { status: 403, body: { error: { code: 'forbidden', message: 'missing or invalid CSRF token' } } } }
      return { status: 200, body: { data: { id: 'lea_1' } } }
    }
    routes['GET /auth/me'] = { person, bindings: [], csrf_token: 'csrf-2', expires_at: '' }
    await api.approveRequest('lea_1')
    const posts = changes()
    expect(posts.length).toBe(2)
    expect(posts[1].headers['X-CSRF-Token']).toBe('csrf-2')
  })
})

describe('authority changes ask first', () => {
  it('does not suspend, reset or change a supervisor before confirmation', async () => {
    routes['GET /supervisor/people'] = { items: [person, { ...person, id: 'per_2', username: 'jun', display_name: 'Jun', supervisor: false }], total: 2 }
    routes['PATCH /supervisor/people/per_2'] = { ...person, id: 'per_2' }
    wrap(<PeoplePage me={person} />)
    await screen.findByText('Jun')
    for (const label of ['Suspend', 'Reset', 'Make supervisor']) {
      fireEvent.click(screen.getAllByRole('button', { name: label })[0])
      expect(changes().length).toBe(0)
      fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    }
    fireEvent.click(screen.getByRole('button', { name: 'Suspend' }))
    const dialog = screen.getByRole('dialog')
    fireEvent.click(Array.from(dialog.querySelectorAll('button')).find((b) => b.textContent === 'Suspend')!)
    await waitFor(() => expect(changes().map((c) => c.method + ' ' + c.path)).toEqual(['PATCH /supervisor/people/per_2']))
  })
})

describe('approval mode', () => {
  const account = {
    provider_id: 'prv_1', cloud_account_id: '1234567890123456', name: 'demo', provider_type: 'aliyun', status: 'active',
    role: 'administrator', highest_permission: 'full', approval_mode: 'read', automatic_up_to: 'read',
  }

  it('keeps the end of a temporary mode when saved unchanged', async () => {
    const end = new Date(Date.now() + 3600_000).toISOString()
    routes['GET /me/accounts'] = { items: [{ ...account, approval_mode: 'write', approval_mode_expires_at: end }], total: 1 }
    routes['PUT /me/accounts/prv_1/mode'] = (b: unknown) => ({ status: 200, body: { data: { ...account, ...(b as object) } } })
    wrap(<AccountsPage person={{ ...person, supervisor: false }} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Change' }))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(changes().length).toBe(1))
    expect(changes()[0].path).toBe('/me/accounts/prv_1/mode')
    const sent = changes()[0].body as { mode: string; expires_in_seconds: number }
    expect(sent.mode).toBe('write')
    expect(sent.expires_in_seconds).toBeGreaterThan(3500)
    expect(sent.expires_in_seconds).toBeLessThanOrEqual(3600)
  })

  it('asks before keeping a temporary mode longer', async () => {
    const end = new Date(Date.now() + 3600_000).toISOString()
    routes['GET /me/accounts'] = { items: [{ ...account, approval_mode: 'write', approval_mode_expires_at: end }], total: 1 }
    routes['PUT /me/accounts/prv_1/mode'] = account
    wrap(<AccountsPage person={{ ...person, supervisor: false }} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Change' }))
    fireEvent.change(screen.getByRole('combobox'), { target: { value: '86400' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(changes().length).toBe(0)
    fireEvent.click(await screen.findByRole('button', { name: 'Switch' }))
    await waitFor(() => expect(changes().length).toBe(1))
    expect((changes()[0].body as { expires_in_seconds: number }).expires_in_seconds).toBe(86400)
  })

  it('asks before raising the mode, on that account only', async () => {
    routes['GET /me/accounts'] = { items: [account], total: 1 }
    routes['PUT /me/accounts/prv_1/mode'] = account
    wrap(<AccountsPage person={{ ...person, supervisor: false }} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Change' }))
    fireEvent.click(screen.getByRole('radio', { name: 'Full mode' }))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(changes().length).toBe(0)
    await screen.findByText(/all your agents on demo/)
    fireEvent.click(screen.getByRole('button', { name: 'Switch' }))
    await waitFor(() => expect(changes().map((c) => c.method + ' ' + c.path)).toEqual(['PUT /me/accounts/prv_1/mode']))
    expect((changes()[0].body as { mode: string }).mode).toBe('full')
  })
})

describe('add an AWS account', () => {
  it('shows the IAM setup and creates an aws account with its role ARN', async () => {
    routes['POST /supervisor/accounts'] = { id: 'prv_9', name: 'prod', type: 'aws', mode: 'sts', region: 'eu-west-1', access_key_id_masked: 'AKIA****', status: 'active', created_at: '' }
    routes['POST /supervisor/accounts/prv_9/test'] = { ok: true, message: 'ok', warning: 'the role allows IAM', tested_at: '' }
    wrap(<AddAccountPage />)
    fireEvent.click(screen.getByRole('radio', { name: 'AWS' }))
    fireEvent.change(screen.getByLabelText(/^Account ID/), { target: { value: '123456789012' } })
    fireEvent.change(screen.getByLabelText(/^Name/), { target: { value: 'prod' } })
    fireEvent.change(screen.getByLabelText(/^Default region/), { target: { value: 'eu-west-1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    expect(screen.getAllByText(/arn:aws:iam::123456789012:role\/cloud-safeguard/).length).toBeGreaterThan(0)
    expect(screen.queryByText(/acs:ram::/)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'I created them' }))
    fireEvent.change(screen.getByLabelText(/^Access key ID/), { target: { value: 'AKIAEXAMPLE' } })
    fireEvent.change(screen.getByLabelText(/^Secret access key/), { target: { value: 'placeholder' } })
    fireEvent.click(screen.getByRole('button', { name: 'Connect and test' }))
    await screen.findByText('the role allows IAM')
    const sent = changes()[0].body as Record<string, string>
    expect(sent.type).toBe('aws')
    expect(sent.role_arn).toBe('arn:aws:iam::123456789012:role/cloud-safeguard')
    expect(sent.region).toBe('eu-west-1')
  })

  it('says the region is a default, not a limit (issue 4)', () => {
    wrap(<AddAccountPage />)
    fireEvent.click(screen.getByRole('radio', { name: 'AWS' }))
    expect(screen.getByText(/does not limit keys to this region/)).toBeTruthy()
  })
})

describe('sign-in', () => {
  const failLogin = () => {
    routes['POST /auth/login'] = () => ({ status: 401, body: { error: { code: 'unauthorized', message: 'invalid username, password or code' } } })
  }
  const signIn = (password: string) => {
    wrap(<LoginPage onSignedIn={() => {}} />)
    fireEvent.change(screen.getByLabelText(/^Username/), { target: { value: 'admin' } })
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: password } })
    fireEvent.change(screen.getByLabelText(/^Code from your authenticator app/), { target: { value: '123456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
  }

  it('points to account setup when a setup code was typed as the password (issue 5)', async () => {
    failLogin()
    signIn('AbCdEfGhIjKlMnOpQrStUvWxYz012345')
    await screen.findByText('invalid username, password or code')
    expect(screen.getByText(/looks like a setup code/)).toBeTruthy()
  })

  it('gives no setup hint for an ordinary wrong password', async () => {
    failLogin()
    signIn('correct horse battery')
    await screen.findByText('invalid username, password or code')
    expect(screen.queryByText(/looks like a setup code/)).toBeNull()
  })
})

describe('long-lived key', () => {
  const req = {
    id: 'llc_1', provider_id: 'prv_1', cloud_account_id: '123456789012', cloud_account_name: 'prod', provider_type: 'aws',
    owner_id: 'per_1', agent_id: 'agt_1', agent_name: 'claude-code', resource: 's3', permission: 'read', resource_name: 'claudecode',
    reason: 'CDN origin', status: 'pending', created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 3600_000).toISOString(),
  }

  it('creates only after confirming, and shows the secret once', async () => {
    routes['GET /me/long-lived-requests/KEY'] = req
    routes['POST /me/long-lived-requests/KEY/create'] = {
      credential: { ...req, status: 'active', cloud_user: 'csg-1' }, access_key_id: 'AKIALONG', access_key_secret: 'the-secret',
      env: [{ name: 'AWS_ACCESS_KEY_ID', value: 'AKIALONG' }, { name: 'AWS_SECRET_ACCESS_KEY', value: 'the-secret' }],
    }
    wrap(<LongLivedConfirmPage code="KEY" />)
    const create = await screen.findByRole('button', { name: 'Create key' })
    await screen.findByText('claude-code')
    expect((create as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(create)
    await screen.findByText('Long-lived key created')
    expect(screen.getByLabelText('Secret').textContent).toBe('the-secret')
    expect(changes().map((c) => c.method + ' ' + c.path)).toEqual(['POST /me/long-lived-requests/KEY/create'])
  })

  it('declines without creating', async () => {
    routes['GET /me/long-lived-requests/KEY'] = req
    routes['POST /me/long-lived-requests/KEY/deny'] = { ...req, status: 'denied' }
    wrap(<LongLivedConfirmPage code="KEY" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Decline' }))
    await screen.findByText('Nothing was created.')
    expect(changes().map((c) => c.path)).toEqual(['/me/long-lived-requests/KEY/deny'])
  })
})

describe('agent sign-in', () => {
  it('needs the person to confirm the code before Approve works', async () => {
    routes['GET /me/signins/ABC-DEFG'] = { user_code: 'ABC-DEFG', agent_name: 'laptop', description: '', status: 'pending',
      remote_addr: '10.0.0.5', created_at: '', expires_at: new Date(Date.now() + 600_000).toISOString() }
    routes['GET /me/accounts'] = { items: [], total: 0 }
    routes['GET /me/agents'] = { items: [{ id: 'agt_1', name: 'laptop', status: 'active', description: '', token_prefix: '', created_at: '' }], total: 1 }
    routes['POST /me/signins/ABC-DEFG/approve'] = { status: 'approved' }
    wrap(<SignInApprovalPage code="ABC-DEFG" />)
    const approve = await screen.findByRole('button', { name: 'Approve sign-in' })
    await screen.findByText(/Approving replaces it/)
    expect((approve as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(approve)
    expect(changes().length).toBe(0)
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(approve)
    await waitFor(() => expect(changes().map((c) => c.path)).toEqual(['/me/signins/ABC-DEFG/approve']))
  })

  it('approves a command-line sign-in only after the code is confirmed', async () => {
    routes['GET /me/cli-signins/CLI-CODE'] = { user_code: 'CLI-CODE', client_name: 'laptop', status: 'pending',
      remote_addr: '10.0.0.7', created_at: '', expires_at: new Date(Date.now() + 600_000).toISOString() }
    routes['POST /me/cli-signins/CLI-CODE/approve'] = { status: 'approved' }
    const me = { id: 'per_1', username: 'mei', display_name: '', status: 'active', supervisor: true } as unknown as Person
    wrap(<CLISignInApprovalPage code="CLI-CODE" person={me} />)
    const approve = await screen.findByRole('button', { name: 'Approve sign-in' })
    await screen.findByText(/Approving requests and sign-ins is never possible from it/)
    expect((approve as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(approve)
    expect(changes().length).toBe(0)
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(approve)
    await waitFor(() => expect(changes().map((c) => c.path)).toEqual(['/me/cli-signins/CLI-CODE/approve']))
    await screen.findByText('csg is signed in as you')
    // Approved by mistake: it can be withdrawn before csg picks it up.
    routes['POST /me/cli-signins/CLI-CODE/cancel'] = { status: 'denied' }
    fireEvent.click(screen.getByRole('button', { name: 'Withdraw approval' }))
    await screen.findByText('Approval withdrawn')
    expect(changes().map((c) => c.path)).toEqual(['/me/cli-signins/CLI-CODE/approve', '/me/cli-signins/CLI-CODE/cancel'])
  })

  it('offers to withdraw an approval when the page is opened again', async () => {
    routes['GET /me/cli-signins/CLI-CODE'] = { user_code: 'CLI-CODE', client_name: 'laptop', status: 'approved',
      remote_addr: '10.0.0.7', created_at: '', expires_at: new Date(Date.now() + 600_000).toISOString() }
    routes['POST /me/cli-signins/CLI-CODE/cancel'] = { status: 'denied' }
    const me = { id: 'per_1', username: 'mei', display_name: '', status: 'active', supervisor: false } as unknown as Person
    wrap(<CLISignInApprovalPage code="CLI-CODE" person={me} />)
    await screen.findByText('You approved this sign-in')
    expect(screen.queryByRole('button', { name: 'Approve sign-in' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Withdraw approval' }))
    await screen.findByText('Approval withdrawn')
    expect(changes().map((c) => c.path)).toEqual(['/me/cli-signins/CLI-CODE/cancel'])
  })

  it('connects an MCP client only after the destination is confirmed, then returns to it', async () => {
    const id = 'k'.repeat(32)
    routes[`GET /me/mcp-connections/${id}`] = { client_name: 'Claude Code', redirect_uri: 'http://127.0.0.1:40000/callback',
      redirect_host: '127.0.0.1:40000', local: true, suggested_agent_name: 'claude-code', remote_addr: '10.0.0.9',
      created_at: '', expires_at: new Date(Date.now() + 600_000).toISOString() }
    routes[`POST /me/mcp-connections/${id}/approve`] = { redirect_url: 'http://127.0.0.1:40000/callback?code=C&state=S' }
    const went: string[] = []
    redirect.to = (url) => { went.push(url) }
    const me = { id: 'per_1', username: 'mei', display_name: '', status: 'active', supervisor: false } as unknown as Person
    wrap(<MCPConnectApprovalPage id={id} person={me} />)
    const approve = await screen.findByRole('button', { name: 'Approve and connect' })
    expect(screen.getAllByText('127.0.0.1:40000').length).toBeGreaterThan(0)
    expect((screen.getByLabelText(/^Agent name/) as HTMLInputElement).value).toBe('claude-code')
    expect((approve as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.change(screen.getByLabelText(/^Agent name/), { target: { value: 'x' } })
    expect((approve as HTMLButtonElement).disabled).toBe(true)
    fireEvent.change(screen.getByLabelText(/^Agent name/), { target: { value: 'laptop-claude' } })
    fireEvent.click(approve)
    await waitFor(() => expect(went).toEqual(['http://127.0.0.1:40000/callback?code=C&state=S']))
    expect(changes()).toMatchObject([{ method: 'POST', path: `/me/mcp-connections/${id}/approve`, body: { agent_name: 'laptop-claude' } }])
    await screen.findByText('Connected')
  })

  it('remembers a sign-in link once, and only for ten minutes', () => {
    rememberSignIn('ABC-DEFG')
    expect(takeSignIn()).toEqual({ code: 'ABC-DEFG', kind: 'agent' })
    expect(takeSignIn()).toBeNull()
    rememberSignIn('CLI-CODE', 'cli')
    expect(takeSignIn()).toEqual({ code: 'CLI-CODE', kind: 'cli' })
    rememberSignIn('mcp_1', 'mcp')
    expect(takeSignIn()).toEqual({ code: 'mcp_1', kind: 'mcp' })
    const now = Date.now()
    rememberSignIn('OLD-CODE')
    vi.spyOn(Date, 'now').mockReturnValue(now + 11 * 60 * 1000)
    expect(takeSignIn()).toBeNull()
    vi.restoreAllMocks()
  })
})

// keep `act` imported for React's act environment in older setups
void act

describe('loading and failed loads', () => {
  it('shows Loading, never an empty state, until the data arrives', async () => {
    let release: (v: unknown) => void = () => {}
    vi.stubGlobal('fetch', vi.fn(() => new Promise((resolve) => { release = resolve })))
    wrap(<InboxPage person={{ ...person, supervisor: false }} onChange={() => {}} />)
    await screen.findAllByText('Loading…')
    expect(screen.queryByText(/Nothing waits for you/)).toBeNull()
    release(respond(200, { data: { items: [], total: 0 } }))
  })

  it('shows the error, not an empty state, when a load fails', async () => {
    routes['GET /me/requests'] = () => ({ status: 500, body: { error: { code: 'internal', message: 'database is locked' } } })
    routes['GET /me/accounts'] = () => ({ status: 500, body: { error: { code: 'internal', message: 'database is locked' } } })
    wrap(<InboxPage person={{ ...person, supervisor: false }} onChange={() => {}} />)
    await screen.findAllByText(/database is locked/)
    expect(screen.queryByText(/Nothing waits for you/)).toBeNull()
    expect(screen.queryByText('Loading…')).toBeNull()
    cleanup()
    wrap(<AccountsPage person={{ ...person, supervisor: false }} />)
    await screen.findAllByText(/database is locked/)
    expect(screen.queryByText(/no role on any cloud account/)).toBeNull()
  })
})

describe('hands-on findings, 2026-11-23', () => {
  const provider = { id: 'prv_1', name: 'demo', type: 'aliyun', mode: 'mock', region: 'cn-hangzhou', cloud_account_id: '1', status: 'active' }
  const jun = { ...person, id: 'per_2', username: 'jun', display_name: 'Jun', supervisor: false }

  it('warns about revoking only when a role is lowered', async () => {
    routes['GET /me/accounts'] = { items: [], total: 0 }
    routes['GET /me/long-lived'] = { items: [], total: 0 }
    routes['GET /supervisor/long-lived'] = { items: [], total: 0 }
    routes['GET /supervisor/accounts'] = { items: [provider], total: 1 }
    routes['GET /supervisor/people'] = { items: [person, jun], total: 2 }
    routes['GET /supervisor/bindings'] = { items: [{ person_id: 'per_2', provider_id: 'prv_1', role: 'guest' }], total: 1 }
    wrap(<AccountsPage person={person} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Manage' }))
    const select = await screen.findByDisplayValue('Guest · read only')
    fireEvent.change(select, { target: { value: 'member' } })
    await screen.findByText(/Make Jun member/)
    expect(screen.queryByText(/revoked at once/)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    // A supervisor is Administrator everywhere and is not offered a role.
    expect(screen.queryByRole('option', { name: 'Mei' })).toBeNull()
  })

  it('keeps a connection test warning in view, and shows no note before a test', async () => {
    routes['GET /me/accounts'] = { items: [], total: 0 }
    routes['GET /me/long-lived'] = { items: [], total: 0 }
    routes['GET /supervisor/long-lived'] = { items: [], total: 0 }
    routes['GET /supervisor/accounts'] = { items: [provider], total: 1 }
    routes['GET /supervisor/people'] = { items: [person], total: 1 }
    routes['GET /supervisor/bindings'] = { items: [], total: 0 }
    routes['POST /supervisor/accounts/prv_1/test'] = { ok: true, message: 'ok', warning: 'the role allows only ECS, DNS and OSS', tested_at: '' }
    wrap(<AccountsPage person={person} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Manage' }))
    await screen.findByRole('button', { name: 'Test connection' })
    expect(screen.queryByText(/original four/)).toBeNull()
    expect(screen.queryByText(/allows only ECS/)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    expect((await screen.findAllByText(/allows only ECS, DNS and OSS/)).length).toBeGreaterThan(0)
  })

  it('does not offer to remove, reset or suspend the last supervisor', async () => {
    routes['GET /supervisor/people'] = { items: [person, jun], total: 2 }
    wrap(<PeoplePage me={person} />)
    await screen.findByText('Jun')
    expect(screen.getByText(/last supervisor/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Remove supervisor' })).toBeNull()
    expect(screen.getAllByRole('button', { name: 'Reset' }).length).toBe(1) // Jun's only
  })

  it('names a refused limit by its label', async () => {
    routes['GET /me/cli-sessions'] = { items: [], total: 0 }
    routes['GET /supervisor/settings'] = {
      max_lease_ttl_seconds: 3600, pending_timeout_seconds: 600, max_concurrent_leases_per_agent: 3,
      leases_per_minute_per_agent: 6, max_refresh_lifetime_seconds: 86400,
    }
    routes['PUT /supervisor/settings'] = () => ({ status: 400, body: { error: { code: 'bad_request', message: 'max_concurrent_leases_per_agent must be positive' } } })
    wrap(<SettingsPage person={person} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Save limits' }))
    await screen.findByText('"Open requests and credentials per agent" must be positive')
    expect(screen.getByText(/seconds · 1 h/)).toBeTruthy()
  })
})

describe('duration', () => {
  it('says day, not days, for one day', () => {
    expect(duration(86400)).toBe('1 day')
    expect(duration(2 * 86400)).toBe('2 days')
    expect(duration(3600)).toBe('1 h')
  })
})
