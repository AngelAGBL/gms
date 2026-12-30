import type tls from 'tls';
import { StatusCode } from '../../constants.ts';
import { t } from '../../utils/i18n.ts';
import { AdminError, getEffectiveEntries, listAdmins, listRejected } from '../../services/admins.ts';
import { authorTag, countComments, listAllComments } from '../../services/comments.ts';
import { L, send, page, type Ctx, flashLines, sec, navLinks, head } from './ui.ts';

const COMMENTS_PER_PAGE = 20;

export function adminErrorReply(socket: tls.TLSSocket, error: AdminError) {
  switch (error.code) {
    case 'DB':
      return send(socket, StatusCode.TEMPORARY_FAILURE, t('err_db'));
    case 'NOT_FOUND':
      return send(socket, StatusCode.NOT_FOUND, t('err_notfound'));
    case 'INVALID_FP':
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_fp'));
    case 'INVALID_LABEL':
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_label'));
    case 'DUPLICATE':
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_dup'));
    case 'LIMIT':
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_limit'));
    default:
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_nomatch'));
  }
}

export async function usersPage(c: Ctx, input: string): Promise<void> {
  let entries;
  let dbDown = false;
  try {
    entries = await listAdmins();
  } catch (error) {
    if (!(error instanceof AdminError)) throw error;
    dbDown = true;
    entries = (await getEffectiveEntries()).filter((e) => e.root);
  }
  const lines = [...head(c, t('users')), t('users_intro'), '', ...flashLines(input)];
  if (dbDown) lines.push(`⚠ ${t('err_db')}`, '');
  lines.push(...sec('sec_admins'), '');
  for (const e of entries) {
    if (e.root) lines.push(`* ${t('user_root', e.fingerprint)}`);
    else {
      lines.push(`* ${t('user_row', L(e.label), e.fingerprint, e.createdAt?.toISOString() ?? '', L(e.createdBy))}`);
      lines.push(`=> ${c.base}/do/udel/${encodeURIComponent(e.id ?? '')} 🗑 ${t('user_remove', L(e.label))}`);
    }
  }
  lines.push(...sec('sec_actions'), `=> ${c.base}/do/uadd ➕ ${t('user_add')}`);
  const rej = listRejected();
  lines.push(...sec('sec_rejected'), t('rejected_intro', rej.length), '');
  if (rej.length === 0) lines.push(t('rejected_none'));
  for (const r of rej) {
    lines.push(`* ${t('rejected_row', r.prefix, r.count, r.lastSeen.toISOString())}`);
    lines.push(`=> ${c.base}/do/uapprove/${r.prefix} ✔ ${t('user_approve', r.prefix)}`);
  }
  lines.push(...navLinks(c));
  page(c.socket, lines);
}

export async function commentsPage(c: Ctx, pageArg: string | undefined, input = ''): Promise<void> {
  const pageNum = pageArg !== undefined && /^\d{1,6}$/.test(pageArg) ? Number(pageArg) : 0;
  const total = await countComments();
  const pages = Math.max(1, Math.ceil(total / COMMENTS_PER_PAGE));
  const items = await listAllComments(pageNum * COMMENTS_PER_PAGE, COMMENTS_PER_PAGE);
  const lines = [...head(c, t('comments')), t('comments_title', pageNum + 1, pages, total), '', ...flashLines(input)];
  if (items.length === 0) lines.push(t('no_comments'));
  for (const it of items) {
    const when = it.timestamp instanceof Date ? it.timestamp.toISOString() : '';
    lines.push(`* ${L(it.username)}${authorTag(it.fingerprint)} (${when}) /${L(it.filePath)}`, `> ${L(it.comment)}`);
    if (it.fingerprint) lines.push(`  SHA-256: ${it.fingerprint}`);
    lines.push(`=> ${c.base}/do/cdel/${encodeURIComponent(it.id)} 🗑 ${t('delete_comment')}`, '');
  }
  if (pageNum > 0) lines.push(`=> ${c.base}/comments/${pageNum - 1} ${t('newer')}`);
  if (pageNum + 1 < pages) lines.push(`=> ${c.base}/comments/${pageNum + 1} ${t('older')}`);
  page(c.socket, lines);
}
