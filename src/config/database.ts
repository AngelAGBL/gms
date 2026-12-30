import { MongoClient, Db, Collection, ObjectId } from 'mongodb';
import logger from './logger.ts';
import { config } from './server.ts';
import { LOGS_RETENTION_DAYS } from '../constants.ts';
import { buildMongoUrl } from '../utils/mongo-url.ts';

export interface Comment {
  username: string;
  comment: string;
  timestamp: Date;
  filePath: string;
  /** SHA-256 of the author's client certificate (64 uppercase hex). Absent on old comments. Never log it. */
  fingerprint?: string;
}

export interface AdminDoc {
  _id?: ObjectId;
  label: string;
  /** 64 uppercase hex chars (SHA-256 of the client certificate). Never log it. */
  fingerprint: string;
  createdAt: Date;
  /** Label of the admin that created the entry, or `root` for env admins. */
  createdBy: string;
  /** Role name. Absent on entries created before roles existed (read as the default role). */
  role?: string;
}

/** One persisted log line (already redacted at ingest). `level` is the pino number. */
export interface LogDoc {
  _id?: ObjectId;
  ts: Date;
  time: string;
  level: number;
  msg: string;
}

/** One persisted statistics document: `h:<ms>` hourly counters or `d:<YYYYMMDD>` daily routes. `hour` drives the TTL. */
export interface StatsDoc {
  _id: string;
  kind: 'h' | 'd';
  hour: Date;
  [field: string]: unknown;
}

class Database {
  private client: MongoClient | null = null;
  private db: Db | null = null;
  private commentsCollection: Collection<Comment> | null = null;
  private adminsCollection: Collection<AdminDoc> | null = null;
  private logsCollection: Collection<LogDoc> | null = null;
  private statsCollection: Collection<StatsDoc> | null = null;

  async connect(): Promise<void> {
    const mongoUrl = buildMongoUrl();
    const dbName = process.env.MONGO_DB || 'gemini_comments';

    try {
      this.client = new MongoClient(mongoUrl);
      await this.client.connect();
      this.db = this.client.db(dbName);
      this.commentsCollection = this.db.collection<Comment>('comments');
      
      // Create index for faster queries
      await this.commentsCollection.createIndex({ filePath: 1, timestamp: -1 });
      this.adminsCollection = this.db.collection<AdminDoc>('admins');
      await this.adminsCollection.createIndex({ fingerprint: 1 }, { unique: true });
      
      this.logsCollection = this.db.collection<LogDoc>('logs');
      await this.logsCollection.createIndex({ ts: 1 }, { expireAfterSeconds: LOGS_RETENTION_DAYS * 86400 });
      await this.logsCollection.createIndex({ level: 1, ts: -1 });
      this.statsCollection = this.db.collection<StatsDoc>('stats');
      const statsTtl = config.statsRetentionDays * 86400;
      try {
        await this.statsCollection.createIndex({ hour: 1 }, { expireAfterSeconds: statsTtl });
      } catch (error) {
        // Retention changed since the index was created: update its TTL in place.
        const code = (error as { code?: number }).code;
        if (code !== 85 && code !== 86) throw error;
        await this.db.command({ collMod: 'stats', index: { keyPattern: { hour: 1 }, expireAfterSeconds: statsTtl } });
      }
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
      this.adminsCollection = null;
      this.logsCollection = null;
      this.statsCollection = null;
      logger.info('Disconnected from MongoDB');
    }
  }

  getCommentsCollection(): Collection<Comment> {
    if (!this.commentsCollection) {
      throw new Error('Database not connected');
    }
    return this.commentsCollection;
  }

  getAdminsCollection(): Collection<AdminDoc> {
    if (!this.adminsCollection) {
      throw new Error('Database not connected');
    }
    return this.adminsCollection;
  }

  getLogsCollection(): Collection<LogDoc> {
    if (!this.logsCollection) {
      throw new Error('Database not connected');
    }
    return this.logsCollection;
  }
  getStatsCollection(): Collection<StatsDoc> {
    if (!this.statsCollection) {
      throw new Error('Database not connected');
    }
    return this.statsCollection;
  }

  isConnected(): boolean {
    return this.client !== null && this.db !== null;
  }
}

export const database = new Database();
