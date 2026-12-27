import { MongoClient, Db, Collection } from 'mongodb';
import logger from './logger.ts';

export interface Comment {
  username: string;
  comment: string;
  timestamp: Date;
  filePath: string;
}

/** Token-login admin session, keyed by the hash of the client certificate fingerprint. */
export interface AdminSession {
  _id: string;
  created: Date;
  lastSeen: Date;
  /** Earliest of (lastSeen + idle TTL) and (created + max lifetime); drives the TTL index. */
  expiresAt: Date;
}

export const ADMIN_SESSIONS_COLLECTION = 'admin_sessions';
export const ADMIN_SESSIONS_TTL_INDEX = 'admin_sessions_expires_ttl';

class Database {
  private client: MongoClient | null = null;
  private db: Db | null = null;
  private commentsCollection: Collection<Comment> | null = null;
  private sessionsCollection: Collection<AdminSession> | null = null;

  async connect(): Promise<void> {
    const mongoUrl = process.env.MONGO_URL || 'mongodb://mongo:27017';
    const dbName = process.env.MONGO_DB || 'gemini_comments';

    try {
      this.client = new MongoClient(mongoUrl);
      await this.client.connect();
      this.db = this.client.db(dbName);
      this.commentsCollection = this.db.collection<Comment>('comments');
      
      // Create index for faster queries
      await this.commentsCollection.createIndex({ filePath: 1, timestamp: -1 });
      
      this.sessionsCollection = this.db.collection<AdminSession>(ADMIN_SESSIONS_COLLECTION);
      // Expired sessions are deleted by MongoDB (its TTL monitor runs about once a minute;
      // the application also checks expiresAt on every lookup).
      await this.sessionsCollection.createIndex(
        { expiresAt: 1 },
        { expireAfterSeconds: 0, name: ADMIN_SESSIONS_TTL_INDEX }
      );
      logger.info(`✓ Connected to MongoDB: ${dbName}`);
    } catch (error) {
      logger.error(`Failed to connect to MongoDB: ${error}`);
      throw error;
    }
  }

  async disconnect(): Promise<void> {
    if (this.client) {
      await this.client.close();
      this.client = null;
      this.db = null;
      this.commentsCollection = null;
      this.sessionsCollection = null;
      logger.info('Disconnected from MongoDB');
    }
  }

  getCommentsCollection(): Collection<Comment> {
    if (!this.commentsCollection) {
      throw new Error('Database not connected');
    }
    return this.commentsCollection;
  }

  getAdminSessionsCollection(): Collection<AdminSession> {
    if (!this.sessionsCollection) {
      throw new Error('Database not connected');
    }
    return this.sessionsCollection;
  }

  isConnected(): boolean {
    return this.client !== null && this.db !== null;
  }
}

export const database = new Database();
