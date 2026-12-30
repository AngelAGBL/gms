import { ObjectId } from 'mongodb';
import { database, type Comment } from '../config/database.ts';
import logger from '../config/logger.ts';

/**
 * Neutralizes control characters (notably CR/LF) so stored values cannot inject
 * extra gemtext lines when rendered unescaped via `{{{comments}}}`.
 */
const sanitize = (text: string): string =>
  text.replace(/[\u0000-\u001F\u007F]/g, ' ').trim();

export async function getComments(filePath: string): Promise<Comment[]> {
  if (!database.isConnected()) return [];
  try {
    const collection = database.getCommentsCollection();
    return await collection
      .find({ filePath })
      .sort({ timestamp: 1 })
      .toArray();
  } catch (error) {
    logger.error(`Error fetching comments for ${filePath}: ${error}`);
    return [];
  }
}

export async function addComment(
  filePath: string,
  username: string,
  comment: string,
  fingerprint?: string
): Promise<boolean> {
  if (!database.isConnected()) return false;
  try {
    const collection = database.getCommentsCollection();
    await collection.insertOne({
      filePath,
      username: sanitize(username),
      comment: sanitize(comment),
      timestamp: new Date(),
      ...(fingerprint ? { fingerprint } : {})
    });
    logger.info(`Comment added for ${filePath} by ${sanitize(username)}`);
    return true;
  } catch (error) {
    logger.error(`Error adding comment: ${error}`);
    return false;
  }
}

/** Short, stable author tag (` #3F9A21`) so equal certificate names can be told apart. */
export function authorTag(fingerprint: string | undefined): string {
  return fingerprint && /^[0-9A-F]{64}$/.test(fingerprint) ? ` #${fingerprint.slice(0, 6)}` : '';
}
export function formatComments(comments: Comment[]): string {
  if (!comments || comments.length === 0) {
    return '\nNo hay comentarios aún.\n';
  }
  
  const formatDate = (date: Date): string => {
    const day = String(date.getDate()).padStart(2, '0');
    const month = date.toLocaleString('en-US', { month: 'long' }).toLowerCase();
    const year = date.getFullYear();
    const time = date.toLocaleString('en-US', { 
      hour: '2-digit', 
      minute: '2-digit', 
      second: '2-digit',
      hour12: true 
    });
    return `📅 ${day} ${month} ${year} - ⏰ ${time}`;
  };
  
  let result = '';
  for (const comment of comments) {
    const date = formatDate(comment.timestamp);
    // Sanitize again at render time to also neutralize any legacy data.
    result += `\n👤 ${sanitize(comment.username)}${authorTag(comment.fingerprint)} - ${date}\n`;
    result += `> ${sanitize(comment.comment)}\n`;
  }
  return result;
}

/** A stored comment together with its document id (admin use). */
export type StoredComment = Comment & { id: string };

/** Lists comments across all pages, newest first. */
export async function listAllComments(skip: number, limit: number): Promise<StoredComment[]> {
  if (!database.isConnected()) return [];
  try {
    const docs = await database
      .getCommentsCollection()
      .find({})
      .sort({ timestamp: -1 })
      .skip(skip)
      .limit(limit)
      .toArray();
    return docs.map((d) => ({
      ...d,
      id: String((d as unknown as { _id: ObjectId })._id),
    }));
  } catch (error) {
    logger.error(`Error listing comments: ${error}`);
    return [];
  }
}

export async function countComments(): Promise<number> {
  if (!database.isConnected()) return 0;
  try {
    return await database.getCommentsCollection().countDocuments({});
  } catch (error) {
    logger.error(`Error counting comments: ${error}`);
    return 0;
  }
}

/** Deletes a comment by id. Returns false if the id is invalid or not found. */
export async function deleteCommentById(id: string): Promise<boolean> {
  if (!database.isConnected()) return false;
  try {
    if (!ObjectId.isValid(id)) return false;
    const result = await database
      .getCommentsCollection()
      .deleteOne({ _id: new ObjectId(id) } as never);
    return result.deletedCount === 1;
  } catch (error) {
    logger.error(`Error deleting comment ${id}: ${error}`);
    return false;
  }
}
