import { StatusCode } from '../../constants.ts';
import { t } from '../../utils/i18n.ts';
import { isShadowedPath } from '../../utils/safe-path.ts';
import { FileError, appendLine, createFile, makeDir, moveEntry, removeEntry, statEntry, writeAtomic } from '../../services/files.ts';
import { addAdmin, approveRejected, APPROVE_PREFIX_LEN, listAdmins, removeAdmin } from '../../services/admins.ts';
import { safeEqual } from '../../services/auth.ts';
import { setMaintenance } from '../../runtime/maintenance.ts';
import { deleteCommentById } from '../../services/comments.ts';
import { InputError, decodeParts, decodeInput, parentOf, baseName, join, enc, L, send, type Ctx, done, recordWrite, actorLabel, recordAdminAudit } from './ui.ts';

const APPEND_MAX_EXISTING = 8 * 1024 * 1024;

export async function doAction(c: Ctx, action: string | undefined, pathParts: string[], rawInput: string): Promise<void> {
  const rel = action === 'cdel' ? '' : decodeParts(pathParts);
  const ask = (key: string, ...args: Array<string | number>) =>
    send(c.socket, StatusCode.INPUT, L(t(key, ...args)));
  const redirect = (to: string) => send(c.socket, StatusCode.REDIRECT_TEMPORARY, to);
  const has = rawInput !== '';
  const value = () => decodeInput(rawInput);
  /** Content under public/admin would never be served: refuse to create it. */
  const noShadow = (target: string) => {
    if (isShadowedPath(target)) throw new FileError('FORBIDDEN');
  };

  switch (action) {
    case 'write': {
      if (rel === '') throw new InputError('path');
      noShadow(rel);
      if (!has) return ask('p_write');
      await writeAtomic(rel, value());
      recordWrite(c, 'write', rel);
      return redirect(`${c.base}/files/${enc(rel)}${done('write')}`);
    }
    case 'append': {
      if (rel === '') throw new InputError('path');
      noShadow(rel);
      if (!has) return ask('p_append');
      try {
        await appendLine(rel, value(), APPEND_MAX_EXISTING);
      } catch (error) {
        if (error instanceof FileError && error.code === 'BAD_PATH' && error.message === 'File too large') {
          return send(c.socket, StatusCode.BAD_REQUEST, t('too_big_edit'));
        }
        throw error;
      }
      recordWrite(c, 'append', rel);
      return redirect(`${c.base}/files/${enc(rel)}${done('append')}`);
    }
    case 'maintenance': {
      if (rel !== 'on' && rel !== 'off') throw new InputError('path');
      setMaintenance(rel === 'on');
      recordAdminAudit(c, 'maintenance', rel);
      return redirect(`${c.base}/maintenance${done('maint')}`);
    }
    case 'mkfile':
    case 'mkdir': {
      if (!has) return ask(action === 'mkfile' ? 'p_mkfile' : 'p_mkdir', rel || '');
      const name = value().replace(/^\/+/, '');
      const target = join(rel, name);
      noShadow(target);
      if (action === 'mkfile') await createFile(target);
      else await makeDir(target);
      recordWrite(c, action, target);
      return redirect(`${c.base}/files/${enc(target)}${action === 'mkfile' ? '' : '/'}${done(action)}`);
    }
    case 'mv': {
      if (rel === '') throw new InputError('path');
      if (!has) return ask('p_mv');
      const dest = value().replace(/^\/+/, '');
      noShadow(dest);
      await moveEntry(rel, dest);
      const st = await statEntry(dest);
      recordWrite(c, 'mv', `${rel} -> ${dest}`);
      return redirect(`${c.base}/files/${enc(dest)}${st?.isDir ? '/' : ''}${done('mv')}`);
    }
    case 'rm': {
      if (rel === '') throw new InputError('path');
      const name = baseName(rel);
      if (!has) return ask('p_rm', name);
      if (value() !== name) return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      await removeEntry(rel);
      recordWrite(c, 'rm', rel);
      return redirect(`${c.base}/files/${enc(parentOf(rel))}${done('rm')}`);
    }
    case 'uadd': {
      if (!has) return ask('p_uadd');
      const [fp = '', ...words] = value().trim().split(/\s+/);
      const entry = await addAdmin(fp, words.join(' '), await actorLabel(c));
      recordAdminAudit(c, 'admin-add', entry.label);
      return redirect(`${c.base}/users${done('uadd')}`);
    }
    case 'udel': {
      const id = pathParts[0] ?? '';
      if (!/^[0-9a-f]{24}$/i.test(id)) return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
      const entry = (await listAdmins()).find((a) => a.id === id);
      if (!entry) return send(c.socket, StatusCode.NOT_FOUND, t('err_notfound'));
      if (c.fingerprint && safeEqual(entry.fingerprint, c.fingerprint)) {
        return send(c.socket, StatusCode.BAD_REQUEST, t('err_admin_self'));
      }
      if (!has) return ask('p_udel', entry.label);
      if (value() !== entry.label) return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      await removeAdmin(id);
      recordAdminAudit(c, 'admin-remove', entry.label);
      return redirect(`${c.base}/users${done('udel')}`);
    }
    case 'uapprove': {
      const prefix = (pathParts[0] ?? '').toUpperCase();
      if (!new RegExp(`^[0-9A-F]{${APPROVE_PREFIX_LEN}}$`).test(prefix)) return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
      if (!has) return ask('p_uapprove', prefix);
      const [typed = '', ...words] = value().trim().split(/\s+/);
      if (typed.toUpperCase() !== prefix) return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      const entry = await approveRejected(prefix, words.join(' '), await actorLabel(c));
      recordAdminAudit(c, 'admin-approve', entry.label);
      return redirect(`${c.base}/users${done('uapprove')}`);
    }
    case 'cdel': {
      const id = pathParts[0] ?? '';
      if (!has) return ask('p_cdel');
      if (value().trim().toLowerCase() !== 'yes') return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      const ok = await deleteCommentById(id);
      if (!ok) return send(c.socket, StatusCode.NOT_FOUND, t('err_notfound'));
      recordWrite(c, 'comment-delete', id.slice(0, 24));
      return redirect(`${c.base}/comments${done('cdel')}`);
    }
    default:
      return send(c.socket, StatusCode.NOT_FOUND, 'Not Found');
  }
}
