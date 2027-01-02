import { initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  updateProfile,
  signInAnonymously,
  RecaptchaVerifier,
  signInWithPhoneNumber,
  type ConfirmationResult,
  type User,
} from 'firebase/auth';
import {
  getFirestore,
  initializeFirestore,
  doc,
  setDoc,
  getDoc,
  getDocFromServer,
  getDocs,
  collection,
  query,
  where,
  orderBy,
  onSnapshot,
  addDoc,
  updateDoc,
  arrayUnion,
  increment,
  runTransaction,
  deleteDoc,
  limit,
  getCountFromServer,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';

// Initialize Firebase App
const app = initializeApp(firebaseConfig);

// Initialize Firebase Auth
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

// Initialize Firestore with configured databaseId if specified
const config = firebaseConfig as Record<string, any>;
const databaseId = config.firestoreDatabaseId && config.firestoreDatabaseId !== '(default)'
  ? config.firestoreDatabaseId
  : undefined;

function createFirestoreInstance() {
  const settings = {
    experimentalForceLongPolling: true,
    experimentalLongPollingOptions: { timeoutSeconds: 8 },
    ignoreUndefinedProperties: true,
  };
  try {
    return databaseId
      ? initializeFirestore(app, settings, databaseId)
      : initializeFirestore(app, settings);
  } catch {
    return databaseId ? getFirestore(app, databaseId) : getFirestore(app);
  }
}

export const db = createFirestoreInstance();

// Validate Firestore connectivity after initial page load settles and tab is visible
let testConnectionInFlight = false;
let hasConfirmedConnection = false;

export async function testConnection(): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.onLine === false) {
    return false;
  }
  if (testConnectionInFlight) {
    return hasConfirmedConnection;
  }
  testConnectionInFlight = true;
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    hasConfirmedConnection = true;
    return true;
  } catch (error) {
    const code = typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code?: unknown }).code || '')
      : '';
    // A permission-denied reply confirms the Firestore backend is reachable.
    if (code === 'permission-denied') {
      hasConfirmedConnection = true;
      return true;
    }
    const msg = error instanceof Error ? error.message : String(error);
    if (code === 'unavailable' || msg.includes('the client is offline') || msg.includes('unavailable')) {
      console.warn('Firestore connection temporarily unavailable — retrying automatically when online.');
    }
    return false;
  } finally {
    testConnectionInFlight = false;
  }
}

if (typeof window !== 'undefined') {
  const scheduleConnectionCheck = () => {
    if (hasConfirmedConnection) return;
    if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
      return;
    }
    window.setTimeout(() => {
      if (!hasConfirmedConnection && (typeof document === 'undefined' || document.visibilityState === 'visible')) {
        void testConnection();
      }
    }, 1500);
  };

  if (document.readyState === 'complete') {
    scheduleConnectionCheck();
  } else {
    window.addEventListener('load', scheduleConnectionCheck, { once: true });
  }

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && !hasConfirmedConnection) {
      scheduleConnectionCheck();
    }
  });

  window.addEventListener('online', () => {
    void testConnection();
  });
}

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
  };
}

export function handleFirestoreError(error: unknown, operationType: OperationType, path: string | null) {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  return errInfo;
}

// Authentication helper exports
export {
  signInWithPopup,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  updateProfile,
  signInAnonymously,
  RecaptchaVerifier,
  signInWithPhoneNumber,
  doc,
  setDoc,
  getDoc,
  getDocFromServer,
  getDocs,
  collection,
  query,
  where,
  orderBy,
  onSnapshot,
  addDoc,
  updateDoc,
  arrayUnion,
  increment,
  runTransaction,
  deleteDoc,
  limit,
  getCountFromServer,
};

export type { User, ConfirmationResult };
