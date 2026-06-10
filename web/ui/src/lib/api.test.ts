import { afterEach, describe, expect, it, vi } from 'vitest'

import { apiGet, apiPost, fieldError } from './api'
import type { ApiError, ValidationError } from './api'

type FetchCall = { url: string; init?: RequestInit }

/** Stub global fetch with a canned response; records the last call. */
function stubFetch(opts: {
  ok: boolean
  status?: number
  statusText?: string
  jsonBody?: unknown
  jsonThrows?: boolean
}): { calls: FetchCall[] } {
  const calls: FetchCall[] = []
  const response = {
    ok: opts.ok,
    status: opts.status ?? (opts.ok ? 200 : 400),
    statusText: opts.statusText ?? '',
    json: async () => {
      if (opts.jsonThrows) throw new Error('body is not JSON')
      return opts.jsonBody
    },
  }
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, init })
      return response as Response
    }),
  )
  return { calls }
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('fieldError', () => {
  const errors: ValidationError[] = [
    { loc: ['body', 'budget'], msg: 'must be > 0', type: 'value_error' },
    { loc: ['body', 'provider'], msg: 'field required', type: 'missing' },
  ]

  it('returns the message matched on the leaf of loc', () => {
    expect(fieldError(errors, 'budget')).toBe('must be > 0')
    expect(fieldError(errors, 'provider')).toBe('field required')
  })

  it('returns undefined for an unknown field', () => {
    expect(fieldError(errors, 'api_key')).toBeUndefined()
  })

  it('returns undefined when there are no errors', () => {
    expect(fieldError(undefined, 'budget')).toBeUndefined()
  })
})

describe('apiPost / apiGet', () => {
  it('returns the parsed JSON body on a 2xx response', async () => {
    stubFetch({ ok: true, jsonBody: { engagement_id: 'abc12345' } })
    const body = await apiPost<{ engagement_id: string }>('/api/x', { a: 1 })
    expect(body.engagement_id).toBe('abc12345')
  })

  it('POSTs JSON with the right method, header and serialized body', async () => {
    const { calls } = stubFetch({ ok: true, jsonBody: {} })
    await apiPost('/api/engagements', { budget: 5 })
    expect(calls).toHaveLength(1)
    expect(calls[0].url).toBe('/api/engagements')
    const init = calls[0].init!
    expect(init.method).toBe('POST')
    expect((init.headers as Record<string, string>)['Content-Type']).toBe(
      'application/json',
    )
    expect(JSON.parse(init.body as string)).toEqual({ budget: 5 })
  })

  it('throws an ApiError carrying the pydantic 422 errors envelope', async () => {
    stubFetch({
      ok: false,
      status: 422,
      jsonBody: { errors: [{ loc: ['budget'], msg: 'bad', type: 'x' }] },
    })
    let caught: ApiError | undefined
    try {
      await apiPost('/api/x', {})
    } catch (e) {
      caught = e as ApiError
    }
    expect(caught?.status).toBe(422)
    // the errors stay structured so the form can map them onto fields
    expect(fieldError(caught?.errors, 'budget')).toBe('bad')
  })

  it('surfaces only the HTTP status when the error body is not JSON', async () => {
    stubFetch({
      ok: false,
      status: 500,
      statusText: 'Internal Server Error',
      jsonThrows: true,
    })
    let caught: ApiError | undefined
    try {
      await apiGet('/api/x')
    } catch (e) {
      caught = e as ApiError
    }
    expect(caught?.status).toBe(500)
    expect(caught?.errors).toBeUndefined()
    expect(caught?.message).toBe('Internal Server Error')
  })
})
