/**
 * An edit the gateway refuses leaves the Mochi panel as it was.
 *
 * On a chat whose older messages were moved to an archive the gateway refuses
 * "Edit & resend" (409 `rewind_rotated_chat`) and runs nothing. The panel keeps
 * the edited message and the rows after it on screen until an edit is taken, so
 * a refusal needs no reload. It hands the edit back to the composer only when
 * the user has not typed something else while the request was pending, and it
 * never falls back to a plain send.
 */
import React from 'react'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { i18nT } from '../../../i18n/t'

const rows = [
  { role: 'user', content: 'first question', timestamp: 1000 },
  { role: 'assistant', content: 'first answer', timestamp: 1001 },
  { role: 'user', content: 'second question', timestamp: 2000 },
  { role: 'assistant', content: 'second answer', timestamp: 2001 },
]

type EditResult = { ok: boolean; refused?: boolean; message?: string }
const refused: EditResult = { ok: false, refused: true, message: 'fork the chat to edit it' }

// The first history read answers the transcript; any later one fails the way
// the bridge reports a failed read, with no rows.
const getChatHistory = vi.fn()
const editResend = vi.fn<(text: string, ts: string) => Promise<EditResult>>()
const sendMessage = vi.fn(() => Promise.resolve())

vi.mock('../src/mochiApi', () => ({
  api: {
    getChatHistory: () => getChatHistory(),
    editResend: (text: string, ts: string) => editResend(text, ts),
    sendMessage: (text: string) => sendMessage(text),
    stopGeneration: () => {},
  },
}))

vi.mock('../panel/panelBridge', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../panel/panelBridge')>()),
  reportStat: vi.fn(),
}))

import { ChatPanel } from '../src/renderer/ChatPanel'

function bubbles(container: HTMLElement): string {
  return Array.from(container.querySelectorAll('.msg-bubble')).map((el) => el.textContent ?? '').join('|')
}

async function startEdit(container: HTMLElement, text: string): Promise<HTMLTextAreaElement> {
  await act(async () => {})
  fireEvent.click(screen.getAllByLabelText(i18nT('apps.mochi.chatPanel.edit_resend'))[0])
  const box = container.querySelector('textarea') as HTMLTextAreaElement
  fireEvent.change(box, { target: { value: text } })
  return box
}

describe('mochi ChatPanel edit refused by the gateway', () => {
  beforeEach(() => {
    getChatHistory.mockReset()
    getChatHistory.mockResolvedValueOnce(rows).mockResolvedValue([])
    editResend.mockReset()
    sendMessage.mockClear()
  })
  afterEach(cleanup)

  it('keeps the transcript, the edit mode and the draft without reading history again', async () => {
    editResend.mockResolvedValue(refused)
    const { container } = render(<ChatPanel />)
    const box = await startEdit(container, 'first question, edited')
    await act(async () => {
      fireEvent.keyDown(box, { key: 'Enter' })
    })
    await act(async () => {})

    expect(editResend).toHaveBeenCalledWith('first question, edited', '1000')
    expect(sendMessage).not.toHaveBeenCalled()
    expect(getChatHistory).toHaveBeenCalledTimes(1)
    expect(bubbles(container)).toContain('first question')
    expect(bubbles(container)).toContain('second answer')
    expect(screen.getByText(i18nT('apps.mochi.chat.edit_mode'))).toBeTruthy()
    expect(box.value).toBe('first question, edited')
    expect(container.textContent).toContain('fork the chat to edit it')
  })

  it('does not turn a draft typed while the edit was pending into an edit', async () => {
    let answer: (r: EditResult) => void = () => {}
    editResend.mockImplementation(() => new Promise<EditResult>((resolve) => { answer = resolve }))
    const { container } = render(<ChatPanel />)
    const box = await startEdit(container, 'first question, edited')
    await act(async () => {
      fireEvent.keyDown(box, { key: 'Enter' })
    })
    fireEvent.change(box, { target: { value: 'a new question' } })
    await act(async () => {
      answer(refused)
    })

    expect(box.value).toBe('a new question')
    expect(screen.queryByText(i18nT('apps.mochi.chat.edit_mode'))).toBeNull()
    expect(container.textContent).toContain('fork the chat to edit it')
  })
})
