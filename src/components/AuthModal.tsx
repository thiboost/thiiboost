import React, { useState, useEffect } from 'react';
import {
  X,
  Lock,
  User as UserIcon,
  ShieldCheck,
  ArrowRight,
  AlertCircle,
  CheckCircle2,
  Gift,
  Smartphone,
  Phone,
  ChevronDown,
  Eye,
  EyeOff,
  UserCheck,
  Key,
  Mail,
  RefreshCw,
  Zap,
  Check,
} from 'lucide-react';
import { BrandLogo } from './BrandLogo';
import {
  auth,
  googleProvider,
  signInWithPopup,
  signOut,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  updateProfile,
  db,
  doc,
  setDoc,
  getDoc,
  getDocs,
  collection,
  query,
  where,
} from '../firebase';
import { UserAccount } from '../types';
import { getPhoneVariants, resolveEffectiveUserRole } from '../lib/subAdminUtils';
import { persistActiveSessionAcrossDevices } from '../services/deviceSyncService';
import {
  authFetch,
  setInMemorySessionToken,
  setInMemoryFirebaseToken,
  exchangeFirebaseUserForServerSession,
} from '../lib/authSession';

interface AuthModalProps {
  isOpen: boolean;
  onClose: () => void;
  initialMode?: 'signin' | 'signup' | 'reset_secret';
  targetTabLabel?: string;
  mandatory?: boolean;
  onPhoneAuthSuccess?: (account: UserAccount) => void;
  onAuthSuccessNavigate?: () => void;
}

export const COUNTRY_CODES = [
  { code: '+237', country: 'Cameroun 🇨🇲', flag: '🇨🇲' },
  { code: '+225', country: "Côte d'Ivoire 🇨🇮", flag: '🇨🇮' },
  { code: '+221', country: 'Sénégal 🇸🇳', flag: '🇸🇳' },
  { code: '+243', country: 'RDC 🇨🇩', flag: '🇨🇩' },
  { code: '+229', country: 'Bénin 🇧🇯', flag: '🇧🇯' },
  { code: '+228', country: 'Togo 🇹🇬', flag: '🇹🇬' },
  { code: '+223', country: 'Mali 🇲🇱', flag: '🇲🇱' },
  { code: '+226', country: 'Burkina Faso 🇧🇫', flag: '🇧🇫' },
  { code: '+241', country: 'Gabon 🇬🇦', flag: '🇬🇦' },
  { code: '+242', country: 'Congo 🇨🇬', flag: '🇨🇬' },
  { code: '+235', country: 'Tchad 🇹🇩', flag: '🇹🇩' },
  { code: '+236', country: 'Centrafrique 🇨🇫', flag: '🇨🇫' },
  { code: '+227', country: 'Niger 🇳🇪', flag: '🇳🇪' },
  { code: '+224', country: 'Guinée 🇬🇳', flag: '🇬🇳' },
  { code: '+33', country: 'France 🇫🇷', flag: '🇫🇷' },
  { code: '+1', country: 'USA / Canada 🇺🇸', flag: '🇺🇸' },
];

/**
 * Normalizes any phone number input to standard international digits
 * and generates the internal secure credential identifier.
 */
export const normalizePhoneAuth = (rawPhone: string, countryCode: string = '+237') => {
  let digits = rawPhone.replace(/\D/g, '');
  const ccDigits = countryCode.replace(/\D/g, '');

  if (digits.startsWith('00')) {
    digits = digits.slice(2);
  }
  if (digits.startsWith('0')) {
    digits = digits.slice(1);
  }
  if (!digits.startsWith(ccDigits)) {
    digits = `${ccDigits}${digits}`;
  }

  const fullInternational = `+${digits}`;
  const internalEmail = `phone_${digits}@thiboost.user`;

  return {
    fullInternational,
    cleanDigits: digits,
    internalEmail,
  };
};

const PHONE_GUARD_STORAGE_KEY = 'tb_p_v2';
const PHONE_GUARD_MAX_ATTEMPTS = 3;
const PHONE_GUARD_BLOCK_MS = 24 * 60 * 60 * 1000;

const readLocalPhoneGuard = (variants: string[]): { attempts: number; lockedUntil: number } => {
  try {
    const raw = localStorage.getItem(PHONE_GUARD_STORAGE_KEY);
    if (!raw) return { attempts: 0, lockedUntil: 0 };
    const map = JSON.parse(raw) as Record<string, { c?: number; u?: number }>;
    if (!map || typeof map !== 'object') return { attempts: 0, lockedUntil: 0 };

    const now = Date.now();
    let maxAttempts = 0;
    let maxLockedUntil = 0;
    let mutated = false;

    for (const v of variants) {
      const entry = map[v];
      if (!entry) continue;
      const u = Number(entry.u || 0);
      const c = Number(entry.c || 0);
      if (u > 0 && now >= u) {
        delete map[v];
        mutated = true;
      } else {
        if (c > maxAttempts) maxAttempts = c;
        if (u > maxLockedUntil) maxLockedUntil = u;
      }
    }

    if (mutated) {
      localStorage.setItem(PHONE_GUARD_STORAGE_KEY, JSON.stringify(map));
    }
    return { attempts: maxAttempts, lockedUntil: maxLockedUntil };
  } catch {
    return { attempts: 0, lockedUntil: 0 };
  }
};

const writeLocalPhoneGuard = (variants: string[], attempts: number, lockedUntil: number) => {
  try {
    const raw = localStorage.getItem(PHONE_GUARD_STORAGE_KEY);
    const map: Record<string, { c: number; u: number }> = raw ? JSON.parse(raw) : {};
    for (const v of variants) {
      if (!v) continue;
      if (attempts <= 0 && lockedUntil <= 0) {
        delete map[v];
      } else {
        map[v] = { c: attempts, u: lockedUntil };
      }
    }
    localStorage.setItem(PHONE_GUARD_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage limits
  }
};

const checkPhoneAccessGuard = async (
  variants: string[],
  docsData: any[] = []
): Promise<{ blocked: boolean; attempts: number }> => {
  const now = Date.now();
  const localGuard = readLocalPhoneGuard(variants);
  let attempts = localGuard.attempts;
  let blocked = localGuard.lockedUntil > now;

  for (const d of docsData) {
    if (!d) continue;
    const docUntil = Number(d._s_u || 0);
    const docCount = Number(d._s_c || 0);
    if (docUntil > now) {
      blocked = true;
    }
    if (docUntil === 0 || docUntil > now) {
      if (docCount > attempts) attempts = docCount;
    }
  }

  try {
    const res = await authFetch('/api/auth/phone-guard/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ variants }),
    });
    if (res.ok) {
      const data = await res.json();
      if (data && data.ok === false) {
        blocked = true;
      }
    }
  } catch {
    // fallback to local + Firestore checks
  }

  return { blocked, attempts };
};

const recordPhoneAccessFailure = async (
  variants: string[],
  targetUid?: string | null,
  syncFirestoreDocs: boolean = false
) => {
  const now = Date.now();
  const localGuard = readLocalPhoneGuard(variants);
  const nextAttempts = localGuard.attempts + 1;
  const nextLockedUntil =
    localGuard.lockedUntil > now
      ? localGuard.lockedUntil
      : nextAttempts >= PHONE_GUARD_MAX_ATTEMPTS
      ? now + PHONE_GUARD_BLOCK_MS
      : 0;

  writeLocalPhoneGuard(variants, nextAttempts, nextLockedUntil);

  try {
    const res = await authFetch('/api/auth/phone-guard/fail', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ variants }),
    });
    if (res.ok) {
      const data = await res.json();
      if (data && data.ok === false && nextLockedUntil <= now) {
        writeLocalPhoneGuard(variants, PHONE_GUARD_MAX_ATTEMPTS, now + PHONE_GUARD_BLOCK_MS);
      }
    }
  } catch {
    // non-blocking
  }

  if (syncFirestoreDocs) {
    const guardPatch = { _s_c: nextAttempts, _s_u: nextLockedUntil };
    if (targetUid) {
      setDoc(doc(db, 'users', targetUid), guardPatch, { merge: true }).catch(() => {});
    }
    for (const v of variants) {
      if (v) {
        setDoc(doc(db, 'phone_accounts', v), guardPatch, { merge: true }).catch(() => {});
      }
    }
  }
};

const clearPhoneAccessGuard = async (variants: string[], targetUid?: string | null) => {
  writeLocalPhoneGuard(variants, 0, 0);
  const clearPatch = { _s_c: 0, _s_u: 0 };
  if (targetUid) {
    setDoc(doc(db, 'users', targetUid), clearPatch, { merge: true }).catch(() => {});
  }
  for (const v of variants) {
    if (v) {
      setDoc(doc(db, 'phone_accounts', v), clearPatch, { merge: true }).catch(() => {});
    }
  }
};

export const AuthModal: React.FC<AuthModalProps> = ({
  isOpen,
  onClose,
  initialMode = 'signin',
  targetTabLabel,
  mandatory = false,
  onPhoneAuthSuccess,
  onAuthSuccessNavigate,
}) => {
  // ONLY TWO AUTH CHANNELS: 'phone' (Numéro de Téléphone) or 'google' (Google)
  const [authChannel, setAuthChannel] = useState<'phone' | 'google'>('phone');
  const [mode, setMode] = useState<'signin' | 'signup' | 'reset_secret'>(initialMode);

  // Phone + Password state
  const [selectedCountryCode, setSelectedCountryCode] = useState('+237');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [displayName, setDisplayName] = useState('');

  // Secret code reset / modification state
  const [resetOption, setResetOption] = useState<'know_old' | 'forgot'>('forgot');
  const [oldSecretPassword, setOldSecretPassword] = useState('');
  const [newSecretPassword, setNewSecretPassword] = useState('');
  const [confirmNewSecretPassword, setConfirmNewSecretPassword] = useState('');
  const [showOldSecretPassword, setShowOldSecretPassword] = useState(false);
  const [showNewSecretPassword, setShowNewSecretPassword] = useState(false);
  const [securityAccountAnswer, setSecurityAccountAnswer] = useState('');

  // Referral code state
  const [referralCodeInput, setReferralCodeInput] = useState('');

  // Status feedback & first-run Admin setup state
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [adminNeedsSetup, setAdminNeedsSetup] = useState(false);
  const [adminSetupPassword, setAdminSetupPassword] = useState('');
  const [adminSetupConfirm, setAdminSetupConfirm] = useState('');

  // Synchronize initial mode when modal opens and pre-fill remembered identifier
  useEffect(() => {
    if (isOpen) {
      setMode(initialMode === 'signup' ? 'signup' : 'signin');
      setAuthChannel('google');
      setError(null);
      setSuccessMsg(null);
      setAdminNeedsSetup(false);
      setAdminSetupPassword('');
      setAdminSetupConfirm('');
      try {
        const savedRef = localStorage.getItem('thiboost_pending_referral');
        if (savedRef) {
          setReferralCodeInput(savedRef.toUpperCase());
        }
        const rememberedId = localStorage.getItem('thiboost_last_login_identifier');
        if (rememberedId && !phoneNumber && (initialMode === 'signin' || initialMode === 'reset_secret')) {
          setPhoneNumber(rememberedId);
        }
      } catch (e) {
        console.warn('Storage read notice:', e);
      }
    } else {
      setError(null);
      setSuccessMsg(null);
      setPassword('');
      setConfirmPassword('');
      setOldSecretPassword('');
      setNewSecretPassword('');
      setConfirmNewSecretPassword('');
      setSecurityAccountAnswer('');
      setAdminNeedsSetup(false);
      setAdminSetupPassword('');
      setAdminSetupConfirm('');
    }
  }, [isOpen, initialMode]);

  useEffect(() => {
    if (!isOpen || mandatory) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, mandatory, onClose]);

  if (!isOpen) return null;

  const initUserDoc = async (
    uid: string,
    userEmail: string | null,
    userName: string | null,
    userPhone?: string | null,
    internalAuthEmail?: string | null
  ): Promise<UserAccount> => {
    const now = new Date().toISOString();
    let account: UserAccount = {
      uid,
      email: userEmail || null,
      phoneNumber: userPhone || undefined,
      displayName: userName || (userEmail ? userEmail.split('@')[0] : 'Membre ThiBoost'),
      role: 'user',
      walletBalanceUSD: 0.0,
      createdAt: now,
      isAnonymous: false,
    };

    try {
      const userRef = doc(db, 'users', uid);
      const snap = await getDoc(userRef);
      const resolvedRole = await resolveEffectiveUserRole({
        uid,
        email: userEmail,
        phoneNumber: userPhone,
        role: snap.exists() ? snap.data()?.role : undefined,
      });

      if (!snap.exists()) {
        const generatedRefCode = `TB-${uid.slice(0, 6).toUpperCase()}`;
        const refBy = (referralCodeInput || localStorage.getItem('thiboost_pending_referral') || '').trim().toUpperCase();

        const newDocData = {
          email: userEmail || '',
          internalAuthEmail: internalAuthEmail || (userEmail?.endsWith('@thiboost.user') ? userEmail : null),
          phoneNumber: userPhone || '',
          displayName: userName || (userPhone ? `Membre ${userPhone}` : (userEmail ? userEmail.split('@')[0] : 'Membre ThiBoost')),
          role: resolvedRole,
          walletBalanceUSD: 0.0, // Strictly 0 solde for all new users and guests
          referralCode: generatedRefCode,
          referredBy: refBy || null,
          referralEarningsUSD: 0.0,
          referralsCount: 0,
          referralHistory: [],
          isPhoneAuth: Boolean(userPhone),
          accountType: 'google_auth',
          createdAt: now,
        };

        await setDoc(userRef, newDocData, { merge: true });

        account = {
          ...account,
          ...newDocData,
          email: userEmail || null,
          phoneNumber: userPhone || undefined,
        };
      } else {
        const data = snap.data();
        const patch: Record<string, any> = {
          lastLoginAt: now,
        };
        if (userPhone && !data.phoneNumber) {
          patch.phoneNumber = userPhone;
        }
        if (userEmail && !data.email) {
          patch.email = userEmail;
        }
        if (userName && !data.displayName) {
          patch.displayName = userName;
        }
        if (resolvedRole !== data.role) {
          patch.role = resolvedRole;
        }
        if (Object.keys(patch).length > 0) {
          await setDoc(userRef, patch, { merge: true }).catch(() => {});
        }

        account = {
          uid,
          email: userEmail || data.email || null,
          phoneNumber: data.phoneNumber || userPhone || undefined,
          displayName: data.displayName || userName || (userEmail ? userEmail.split('@')[0] : 'Membre ThiBoost'),
          role: resolvedRole,
          walletBalanceUSD: Number(data.walletBalanceUSD || 0),
          createdAt: data.createdAt || now,
          referralCode: data.referralCode,
          referredBy: data.referredBy,
          referralEarningsUSD: data.referralEarningsUSD,
          referralsCount: data.referralsCount,
          totalSpentUSD: data.totalSpentUSD,
          loyaltyPoints: data.loyaltyPoints,
          loyaltyTier: data.loyaltyTier,
          isVIP: Boolean(data.isVIP),
          hasClaimedFbTrial: Boolean(data.hasClaimedFbTrial),
        };
      }
    } catch (err) {
      console.warn('Could not sync user profile in Firestore:', err);
    }

    return account;
  };

  // First-run Super Admin configuration handler
  const handleInitialAdminClaim = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    if (!adminSetupPassword || adminSetupPassword.length < 6) {
      setError('Le code d’accès administrateur doit comporter au moins 6 caractères.');
      return;
    }
    if (adminSetupPassword !== adminSetupConfirm) {
      setError('Les deux codes saisis ne correspondent pas.');
      return;
    }

    setLoading(true);
    try {
      const res = await authFetch('/api/auth/admin-claim', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          identifier: phoneNumber.trim() || '681356639',
          password: adminSetupPassword,
          confirmPassword: adminSetupConfirm,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.success || !data?.account) {
        throw new Error(data?.error || 'Impossible de configurer l’accès administrateur.');
      }

      // Save permanent admin session FIRST so signOut(auth) firing onAuthStateChanged cannot clear it
      setInMemoryFirebaseToken(null);
      if (data.token) {
        setInMemorySessionToken(data.token);
      }

      const masterAccount = data.account as UserAccount;
      try {
        localStorage.setItem('thiboost_phone_user_session', JSON.stringify(masterAccount));
      } catch {}

      if (auth.currentUser) {
        await signOut(auth).catch(() => {});
      }

      try {
        const safeProfile = {
          uid: masterAccount.uid,
          email: masterAccount.email,
          phoneNumber: masterAccount.phoneNumber,
          displayName: masterAccount.displayName,
          role: 'admin',
          isVIP: true,
          vipGrantedByAdmin: true,
          lastLoginAt: new Date().toISOString(),
        };
        setDoc(doc(db, 'users', masterAccount.uid), safeProfile, { merge: true }).catch(() => {});
        window.dispatchEvent(new CustomEvent('thiboost_phone_login', { detail: masterAccount }));
        persistActiveSessionAcrossDevices(masterAccount);
      } catch {}

      if (onPhoneAuthSuccess) onPhoneAuthSuccess(masterAccount);
      if (onAuthSuccessNavigate) onAuthSuccessNavigate();

      setAdminNeedsSetup(false);
      setSuccessMsg('Code d’accès Administrateur Principal configuré et connexion réussie.');
      setTimeout(() => onClose(), 500);
    } catch (err: any) {
      setError(err?.message || 'Erreur lors de la configuration initiale.');
    } finally {
      setLoading(false);
    }
  };

  // Helper: checks Firestore collections across all phone variants in parallel to reject real duplicates
  const findExistingPhoneInFirestore = async (variants: string[], plusVariants: string[]) => {
    const uniqueVars = Array.from(new Set(variants.filter(Boolean))).slice(0, 6);
    const variantChecks = await Promise.all(
      uniqueVars.map(async (variant) => {
        const [pRes, uRes] = await Promise.allSettled([
          getDoc(doc(db, 'phone_accounts', variant)),
          getDoc(doc(db, 'users', `phone_${variant}`)),
        ]);

        if (pRes.status === 'fulfilled' && pRes.value.exists()) {
          const d = pRes.value.data();
          if (d?.uid || d?.phoneNumber || d?.phoneClean || d?.password) return d;
        }
        if (uRes.status === 'fulfilled' && uRes.value.exists()) {
          const d = uRes.value.data();
          if (d?.uid || d?.phoneNumber || d?.phoneClean || d?.password) return d;
        }

        // Verify referenced user doc exists before treating phone_registry as taken (ignores deleted orphans)
        try {
          const regSnap = await getDoc(doc(db, 'phone_registry', variant));
          if (regSnap.exists()) {
            const refUid = regSnap.data()?.uid || regSnap.data()?.uidRef;
            if (refUid && typeof refUid === 'string' && refUid !== `phone_${variant}`) {
              const refSnap = await getDoc(doc(db, 'users', refUid));
              if (refSnap.exists()) return refSnap.data();
            }
          }
        } catch {}

        return null;
      })
    );

    const directMatch = variantChecks.find(Boolean);
    if (directMatch) return directMatch;

    if (uniqueVars.length > 0 && uniqueVars.length <= 10) {
      try {
        const qClean = query(collection(db, 'users'), where('phoneClean', 'in', uniqueVars));
        const sClean = await getDocs(qClean);
        if (!sClean.empty) return sClean.docs[0].data();
      } catch {}
    }
    if (plusVariants.length > 0 && plusVariants.length <= 10) {
      try {
        const qPlus = query(collection(db, 'users'), where('phoneNumber', 'in', plusVariants));
        const sPlus = await getDocs(qPlus);
        if (!sPlus.empty) return sPlus.docs[0].data();
      } catch {}
    }
    return null;
  };

  // 1. SERVER-VERIFIED PHONE NUMBER / EMAIL REGISTRATION & LOGIN
  const handlePhonePasswordAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    setLoading(true);

    try {
      const rawInput = phoneNumber.trim();
      const isEmailInput = rawInput.includes('@');
      const rawClean = rawInput.replace(/\D/g, '');

      if (!isEmailInput && rawClean.length < 6) {
        throw new Error('Veuillez renseigner un numéro de téléphone mobile valide ou votre adresse email.');
      }
      if (isEmailInput && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(rawInput)) {
        throw new Error('Veuillez renseigner une adresse email valide.');
      }

      if (!password.trim() || password.length < 6) {
        throw new Error('Le mot de passe / code secret doit comporter au moins 6 caractères.');
      }

      const { fullInternational, cleanDigits } = !isEmailInput
        ? normalizePhoneAuth(phoneNumber, selectedCountryCode)
        : { fullInternational: '', cleanDigits: '' };
      const phoneVariants = !isEmailInput ? getPhoneVariants(fullInternational) : { allDigitVariants: [], core9: '' };
      const allCheckVariants = Array.from(
        new Set([cleanDigits, ...phoneVariants.allDigitVariants, phoneVariants.core9].filter(Boolean))
      );
      const allPlusVariants = Array.from(
        new Set([fullInternational, ...allCheckVariants.map((v) => `+${v}`)].filter(Boolean))
      );

      // 👑 SOLE SUPER ADMIN ACCESS (phone 681356639 verified strictly on server with scrypt hash)
      const isSuperAdminPhone =
        !isEmailInput && (phoneVariants.core9 === '681356639' || cleanDigits.endsWith('681356639') || rawClean.endsWith('681356639'));

      if (isSuperAdminPhone) {
        if (mode === 'signup') {
          setMode('signin');
          throw new Error('Ce numéro de téléphone est déjà réservé à un compte existant. Veuillez vous connecter.');
        }

        const loginRes = await authFetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            identifier: rawInput,
            password,
            countryCode: selectedCountryCode,
          }),
        });
        const loginData = await loginRes.json().catch(() => ({}));

        if (loginRes.status === 403 && loginData?.needsAdminSetup) {
          setAdminNeedsSetup(true);
          setAdminSetupPassword('');
          setAdminSetupConfirm('');
          throw new Error(
            loginData?.error || 'Première connexion : définissez votre code d’accès Administrateur Principal.'
          );
        }

        if (!loginRes.ok || !loginData?.success || !loginData?.account) {
          throw new Error(loginData?.error || 'Identifiant ou mot de passe incorrect.');
        }

        // Save permanent Super Admin token & account FIRST so signOut(auth) firing onAuthStateChanged cannot clear or downgrade it
        setInMemoryFirebaseToken(null);
        if (loginData.token) {
          setInMemorySessionToken(loginData.token);
        }

        const masterAccount = loginData.account as UserAccount;
        try {
          localStorage.setItem('thiboost_last_login_identifier', rawInput);
          localStorage.setItem('thiboost_phone_user_session', JSON.stringify(masterAccount));
        } catch {}

        // Disconnect any lingering Firebase Google session so it cannot override the Super Admin session
        if (auth.currentUser) {
          await signOut(auth).catch(() => {});
        }

        const now = new Date().toISOString();
        try {
          const safeDocPayload = {
            uid: masterAccount.uid,
            email: null,
            phoneNumber: masterAccount.phoneNumber,
            displayName: masterAccount.displayName,
            role: 'admin',
            isVIP: true,
            vipGrantedByAdmin: true,
            phoneClean: '237681356639',
            countryCode: '+237',
            accountType: 'master_admin',
            lastLoginAt: now,
          };
          setDoc(doc(db, 'users', masterAccount.uid), safeDocPayload, { merge: true }).catch(() => {});
          window.dispatchEvent(new CustomEvent('thiboost_phone_login', { detail: masterAccount }));
          persistActiveSessionAcrossDevices(masterAccount);
        } catch {}

        if (onPhoneAuthSuccess) onPhoneAuthSuccess(masterAccount);
        if (onAuthSuccessNavigate) onAuthSuccessNavigate();

        setSuccessMsg('Connexion Super Administrateur réussie 👑 ! Bienvenue Thibault.');
        setTimeout(() => onClose(), 500);
        return;
      }

      // Standard Email Signup & Sign-In (verified on server)
      if (isEmailInput) {
        const cleanEmail = rawInput.toLowerCase();

        if (mode === 'signup') {
          if (displayName.trim().length < 2) {
            throw new Error('Veuillez renseigner votre nom ou pseudo (minimum 2 caractères).');
          }
          if (password !== confirmPassword) {
            throw new Error('Les deux mots de passe ne correspondent pas.');
          }

          const refBy = (referralCodeInput || localStorage.getItem('thiboost_pending_referral') || '').trim().toUpperCase();
          let registerRes: Response;
          try {
            registerRes = await authFetch('/api/auth/register', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                email: cleanEmail,
                password,
                confirmPassword,
                displayName: displayName.trim(),
                referralCode: refBy || undefined,
              }),
            });
          } catch {
            throw new Error('Connexion au serveur impossible pour le moment. Vérifiez votre connexion et réessayez.');
          }
          const registerData = await registerRes.json().catch(() => ({}));

          if (registerRes.status === 409 || registerData?.duplicateEmail) {
            setMode('signin');
            throw new Error(
              registerData?.error || 'Cette adresse e-mail est déjà utilisée par un compte existant. Veuillez vous connecter.'
            );
          }
          if (!registerRes.ok || !registerData?.success || !registerData?.account) {
            throw new Error(registerData?.error || 'Impossible de créer le compte pour le moment. Veuillez réessayer.');
          }

          setInMemoryFirebaseToken(null);
          if (registerData.token) {
            setInMemorySessionToken(registerData.token);
          }

          const serverAccount = registerData.account as UserAccount;
          const uid = serverAccount.uid;
          const now = new Date().toISOString();
          const resolvedRole =
            serverAccount.role === 'sub_admin'
              ? 'sub_admin'
              : await resolveEffectiveUserRole({
                  uid,
                  email: cleanEmail,
                  phoneNumber: null,
                  role: serverAccount.role,
                });

          const personalAccountData: UserAccount = {
            ...serverAccount,
            uid,
            email: cleanEmail,
            displayName: serverAccount.displayName || displayName.trim() || cleanEmail.split('@')[0],
            role: resolvedRole,
            walletBalanceUSD: Number(serverAccount.walletBalanceUSD || 0.0),
            createdAt: serverAccount.createdAt || now,
          };

          try {
            localStorage.setItem('thiboost_last_login_identifier', cleanEmail);
            localStorage.setItem('thiboost_phone_user_session', JSON.stringify(personalAccountData));
          } catch {}

          if (auth.currentUser) {
            await signOut(auth).catch(() => {});
          }

          const safeDocPayload = {
            ...personalAccountData,
            isPhoneAuth: false,
            accountType: 'email_database',
            storageType: 'firestore_donnees',
            lastLoginAt: now,
          };
          await setDoc(doc(db, 'users', uid), safeDocPayload, { merge: true }).catch(() => {});

          try {
            window.dispatchEvent(new CustomEvent('thiboost_phone_login', { detail: personalAccountData }));
            persistActiveSessionAcrossDevices(personalAccountData);
          } catch {}

          if (onPhoneAuthSuccess) onPhoneAuthSuccess(personalAccountData);
          if (onAuthSuccessNavigate) onAuthSuccessNavigate();

          setSuccessMsg(`Compte créé avec succès pour ${cleanEmail} ! Synchronisation active.`);
          setTimeout(() => {
            onClose();
            window.dispatchEvent(new CustomEvent('thiboost_account_registered', { detail: personalAccountData }));
          }, 600);
          return;
        }

        const emailLoginRes = await authFetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identifier: cleanEmail, password }),
        });
        const emailLoginData = await emailLoginRes.json().catch(() => ({}));

        if (emailLoginRes.status === 403 && emailLoginData?.needsIdentityCheck) {
          setMode('reset_secret');
          setResetOption('forgot');
          throw new Error(
            emailLoginData?.error ||
              'Ce compte existant nécessite une vérification de sécurité. Confirmez votre nom ou code parrainage pour définir un mot de passe.'
          );
        }

        if (!emailLoginRes.ok || !emailLoginData?.success || !emailLoginData?.account) {
          if (emailLoginRes.status === 404 || emailLoginData?.notFound) {
            setMode('signup');
            setConfirmPassword(password);
          }
          throw new Error(emailLoginData?.error || 'Mot de passe ou code secret incorrect pour cette adresse e-mail.');
        }

        setInMemoryFirebaseToken(null);
        if (emailLoginData.token) {
          setInMemorySessionToken(emailLoginData.token);
        }
        const verifiedEmailAccount = emailLoginData.account as UserAccount;
        try {
          localStorage.setItem('thiboost_last_login_identifier', cleanEmail);
          localStorage.setItem('thiboost_phone_user_session', JSON.stringify(verifiedEmailAccount));
        } catch {}

        if (auth.currentUser) {
          await signOut(auth).catch(() => {});
        }

        const now = new Date().toISOString();
        setDoc(
          doc(db, 'users', verifiedEmailAccount.uid),
          {
            uid: verifiedEmailAccount.uid,
            email: verifiedEmailAccount.email || cleanEmail,
            displayName: verifiedEmailAccount.displayName,
            role: verifiedEmailAccount.role,
            lastLoginAt: now,
          },
          { merge: true }
        ).catch(() => {});

        try {
          window.dispatchEvent(new CustomEvent('thiboost_phone_login', { detail: verifiedEmailAccount }));
          persistActiveSessionAcrossDevices(verifiedEmailAccount);
        } catch {}

        if (onPhoneAuthSuccess) onPhoneAuthSuccess(verifiedEmailAccount);
        if (onAuthSuccessNavigate) onAuthSuccessNavigate();

        setSuccessMsg(`Connexion réussie ! Bienvenue ${verifiedEmailAccount.displayName}.`);
        setTimeout(() => onClose(), 500);
        return;
      }

      const phoneDocRef = doc(db, 'phone_accounts', cleanDigits);
      const guardVariants = allCheckVariants;

      if (mode === 'signup') {
        if (displayName.trim().length < 2) {
          throw new Error('Veuillez renseigner votre nom ou pseudo (minimum 2 caractères).');
        }
        if (password !== confirmPassword) {
          throw new Error('Les deux mots de passe ne correspondent pas.');
        }

        // 1. Check Firestore across phone_accounts & users (ignores orphaned phone_registry docs)
        const existingPhoneData = await findExistingPhoneInFirestore(allCheckVariants, allPlusVariants);
        if (existingPhoneData) {
          setMode('signin');
          throw new Error(
            'Ce numéro de téléphone est déjà utilisé par un compte existant. Veuillez vous connecter.'
          );
        }

        // 2. Atomic Server Registration (withPhoneLock + phone_registry.json + Firestore REST check -> 409 on conflict)
        const refBy = (referralCodeInput || localStorage.getItem('thiboost_pending_referral') || '').trim().toUpperCase();
        let registerRes: Response;
        try {
          registerRes = await authFetch('/api/auth/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              phoneNumber,
              countryCode: selectedCountryCode,
              password,
              confirmPassword,
              displayName: displayName.trim(),
              referralCode: refBy || undefined,
            }),
          });
        } catch {
          throw new Error('Connexion au serveur impossible pour le moment. Vérifiez votre connexion et réessayez.');
        }
        const registerData = await registerRes.json().catch(() => ({}));

        if (registerRes.status === 409 || registerData?.duplicatePhone) {
          setMode('signin');
          throw new Error(
            registerData?.error || 'Ce numéro de téléphone est déjà utilisé par un compte existant. Veuillez vous connecter.'
          );
        }
        if (!registerRes.ok || !registerData?.success || !registerData?.account) {
          throw new Error(registerData?.error || 'Impossible de créer le compte pour le moment. Veuillez réessayer.');
        }

        setInMemoryFirebaseToken(null);
        if (registerData.token) {
          setInMemorySessionToken(registerData.token);
        }

        const serverAccount = registerData.account as UserAccount;
        const uid = serverAccount.uid || `phone_${cleanDigits}`;
        const now = new Date().toISOString();

        // Check resolved effective role (e.g. pre-appointed sub_admin)
        const resolvedRole =
          serverAccount.role === 'sub_admin'
            ? 'sub_admin'
            : await resolveEffectiveUserRole({
                uid,
                email: serverAccount.email || null,
                phoneNumber: fullInternational,
                role: serverAccount.role,
              });

        const personalAccountData: UserAccount = {
          ...serverAccount,
          uid,
          phoneNumber: serverAccount.phoneNumber || fullInternational,
          displayName: serverAccount.displayName || displayName.trim() || `Membre ${fullInternational}`,
          role: resolvedRole,
          walletBalanceUSD: Number(serverAccount.walletBalanceUSD || 0.0),
          createdAt: serverAccount.createdAt || now,
        };

        try {
          localStorage.setItem('thiboost_last_login_identifier', fullInternational);
          localStorage.setItem('thiboost_phone_user_session', JSON.stringify(personalAccountData));
        } catch {}

        if (auth.currentUser) {
          await signOut(auth).catch(() => {});
        }

        // Never store plaintext password in Firestore!
        const safeDocPayload = {
          ...personalAccountData,
          phoneClean: cleanDigits,
          countryCode: selectedCountryCode,
          accountType: 'phone_database',
          storageType: 'firestore_donnees',
          lastLoginAt: now,
        };

        // 3. Persist non-sensitive profile + write-once phone_registry lock across variants in Firestore
        await setDoc(doc(db, 'users', uid), safeDocPayload, { merge: true }).catch(() => {});
        await setDoc(phoneDocRef, safeDocPayload, { merge: true }).catch(() => {});
        for (const variant of allCheckVariants) {
          setDoc(doc(db, 'phone_registry', variant), {
            uid,
            uidRef: uid,
            registered: true,
            createdAt: now,
          }).catch(() => {});
        }

        try {
          window.dispatchEvent(new CustomEvent('thiboost_phone_login', { detail: personalAccountData }));
          persistActiveSessionAcrossDevices(personalAccountData);
        } catch {}

        if (onPhoneAuthSuccess) onPhoneAuthSuccess(personalAccountData);
        if (onAuthSuccessNavigate) onAuthSuccessNavigate();

        setSuccessMsg(
          `Compte créé avec succès pour le ${personalAccountData.phoneNumber} ! Synchronisation active avec vos appareils.`
        );
        setTimeout(() => {
          onClose();
          window.dispatchEvent(new CustomEvent('thiboost_account_registered', { detail: personalAccountData }));
        }, 600);
      } else {
        // Mode 'signin': Enforce brute-force guard strictly on sign-in, never during signup
        const preGuardCheck = await checkPhoneAccessGuard(guardVariants);
        if (preGuardCheck.blocked) {
          throw new Error('Numéro de téléphone ou mot de passe incorrect.');
        }
        // Server-Verified Login (handles scrypt hashing, identity check & lockouts)
        const loginRes = await authFetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            identifier: rawInput,
            password,
            countryCode: selectedCountryCode,
          }),
        });
        const loginData = await loginRes.json().catch(() => ({}));

        if (loginRes.status === 404 || loginData?.notFound) {
          setMode('signup');
          setConfirmPassword(password);
          throw new Error(
            loginData?.error ||
              'Nouveau numéro détecté. Veuillez confirmer vos informations pour finaliser votre inscription.'
          );
        }

        if (loginRes.status === 403 && loginData?.needsIdentityCheck) {
          setMode('reset_secret');
          setResetOption('forgot');
          throw new Error(
            loginData?.error ||
              'Suite à la mise à jour de sécurité, confirmez votre nom ou code parrainage pour définir votre mot de passe.'
          );
        }

        if (loginRes.status === 401 || loginRes.status === 429) {
          await recordPhoneAccessFailure(guardVariants, `phone_${cleanDigits}`, false);
          throw new Error(loginData?.error || 'Numéro de téléphone ou mot de passe incorrect.');
        }

        if (!loginRes.ok || !loginData?.success || !loginData?.account) {
          throw new Error(loginData?.error || 'Une erreur est survenue lors de la connexion.');
        }

        setInMemoryFirebaseToken(null);
        if (loginData.token) {
          setInMemorySessionToken(loginData.token);
        }

        const verifiedAccount = loginData.account as UserAccount;
        const activeUid = verifiedAccount.uid || `phone_${cleanDigits}`;
        const preResolvedRole: 'user' | 'admin' | 'sub_admin' =
          verifiedAccount.role === 'sub_admin'
            ? 'sub_admin'
            : await resolveEffectiveUserRole({
                uid: activeUid,
                email: verifiedAccount.email || null,
                phoneNumber: verifiedAccount.phoneNumber || fullInternational,
                role: verifiedAccount.role,
              });

        const finalAccount: UserAccount = {
          ...verifiedAccount,
          uid: activeUid,
          role: preResolvedRole,
        };

        try {
          localStorage.setItem('thiboost_last_login_identifier', finalAccount.phoneNumber || fullInternational);
          localStorage.setItem('thiboost_phone_user_session', JSON.stringify(finalAccount));
        } catch {}

        if (auth.currentUser) {
          await signOut(auth).catch(() => {});
        }

        await clearPhoneAccessGuard(guardVariants, activeUid);

        // Sync non-sensitive profile fields cleanly (NO plaintext password field!)
        const now = new Date().toISOString();
        setDoc(
          doc(db, 'users', activeUid),
          {
            uid: finalAccount.uid,
            email: finalAccount.email || null,
            phoneNumber: finalAccount.phoneNumber || fullInternational,
            displayName: finalAccount.displayName,
            role: finalAccount.role,
            phoneClean: cleanDigits,
            lastLoginAt: now,
          },
          { merge: true }
        ).catch(() => {});

        try {
          window.dispatchEvent(new CustomEvent('thiboost_phone_login', { detail: finalAccount }));
          persistActiveSessionAcrossDevices(finalAccount);
        } catch {}

        if (onPhoneAuthSuccess) onPhoneAuthSuccess(finalAccount);
        if (onAuthSuccessNavigate) onAuthSuccessNavigate();

        setSuccessMsg('Connexion réussie ! Bienvenue sur ThiBoost.');
        setTimeout(() => onClose(), 600);
      }
    } catch (err: any) {
      let message = 'Une erreur est survenue lors de l’authentification.';
      if (err.code === 'auth/email-already-in-use') {
        message = 'Ce numéro de téléphone possède déjà un compte. Cliquez sur "Se Connecter" pour entrer votre mot de passe.';
      } else if (
        err.code === 'auth/invalid-credential' ||
        err.code === 'auth/wrong-password' ||
        err.code === 'auth/user-not-found' ||
        err.code === 'auth/too-many-requests'
      ) {
        message = 'Numéro de téléphone ou mot de passe incorrect.';
      } else if (err.code === 'auth/weak-password') {
        message = 'Le mot de passe doit comporter au moins 6 caractères.';
      } else if (err.message) {
        message = err.message;
      }
      setError(message);
    } finally {
      setLoading(false);
    }
  };

  // 2. SERVER-VERIFIED SECRET CODE RESET
  const handleResetSecretCode = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    setLoading(true);

    try {
      const rawInput = phoneNumber.trim();
      if (!rawInput) {
        throw new Error('Veuillez renseigner votre numéro de téléphone mobile ou adresse e-mail.');
      }
      if (!newSecretPassword || newSecretPassword.length < 6) {
        throw new Error('Le nouveau code secret doit comporter au moins 6 caractères ou chiffres.');
      }
      if (newSecretPassword !== confirmNewSecretPassword) {
        throw new Error('La confirmation du nouveau code secret ne correspond pas.');
      }
      if (resetOption === 'forgot' && securityAccountAnswer.trim().length < 3) {
        throw new Error(
          'Veuillez saisir votre nom complet, adresse e-mail ou code de parrainage enregistré pour vérifier votre identité.'
        );
      }

      const res = await authFetch('/api/auth/reset-secret', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          identifier: rawInput,
          resetOption,
          oldPassword: oldSecretPassword,
          newPassword: newSecretPassword,
          confirmNewPassword: confirmNewSecretPassword,
          securityAnswer: securityAccountAnswer.trim(),
          countryCode: selectedCountryCode,
        }),
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.success) {
        throw new Error(data?.error || 'Impossible de modifier le code secret. Vérifiez vos informations.');
      }

      if (!rawInput.includes('@')) {
        const { fullInternational, cleanDigits } = normalizePhoneAuth(rawInput, selectedCountryCode);
        const variants = getPhoneVariants(fullInternational);
        writeLocalPhoneGuard(
          Array.from(new Set([cleanDigits, ...variants.allDigitVariants].filter(Boolean))),
          0,
          0
        );
      }

      setSuccessMsg(
        data?.message ||
          'Votre code secret a été modifié avec succès ! Vous pouvez désormais vous connecter avec votre nouveau code.'
      );
      setPassword(newSecretPassword);
      setMode('signin');
    } catch (err: any) {
      setError(err?.message || 'Erreur lors de la modification du code secret.');
    } finally {
      setLoading(false);
    }
  };

  // 3. GOOGLE AUTHENTICATION
  const handleGoogleSignIn = async () => {
    setError(null);
    setSuccessMsg(null);
    setLoading(true);
    try {
      const pendingRef = (
        referralCodeInput ||
        localStorage.getItem('thiboost_pending_referral') ||
        ''
      )
        .trim()
        .toUpperCase();
      if (pendingRef) {
        try {
          localStorage.setItem('thiboost_pending_referral', pendingRef);
        } catch {}
      }

      // Clear any previous non-Firebase (Admin / phone / email) session so Google login starts cleanly isolated
      await authFetch('/api/auth/clear-session', { method: 'POST' }).catch(() => {});
      setInMemorySessionToken(null);
      try {
        localStorage.removeItem('thiboost_phone_user_session');
        localStorage.removeItem('thiboost_current_phone_user');
        sessionStorage.removeItem('thiboost_admin_active_tab');
      } catch {}

      const cred = await signInWithPopup(auth, googleProvider);
      const exchanged = await exchangeFirebaseUserForServerSession(cred.user, pendingRef || null);

      // Duplicate phone protection when linking Google phoneNumber
      if (cred.user.phoneNumber) {
        const variants = getPhoneVariants(cred.user.phoneNumber);
        const existingPhoneDoc = await findExistingPhoneInFirestore(
          variants.allDigitVariants,
          [cred.user.phoneNumber, ...variants.allDigitVariants.map((v) => `+${v}`)]
        );
        if (existingPhoneDoc && existingPhoneDoc.uid && existingPhoneDoc.uid !== cred.user.uid) {
          throw new Error('Ce numéro de téléphone est déjà associé à un autre compte existant.');
        }
      }

      const googleDisplayName =
        cred.user.displayName?.trim() ||
        (cred.user.email ? cred.user.email.split('@')[0] : 'Membre ThiBoost');
      const firestoreAccount = await initUserDoc(
        cred.user.uid,
        cred.user.email,
        googleDisplayName,
        cred.user.phoneNumber
      );

      const userAccount: UserAccount = exchanged.account
        ? {
            ...firestoreAccount,
            ...exchanged.account,
            walletBalanceUSD: Math.max(
              Number(exchanged.account.walletBalanceUSD || 0),
              Number(firestoreAccount.walletBalanceUSD || 0)
            ),
            referralCode: firestoreAccount.referralCode || exchanged.account.referralCode,
            referredBy: firestoreAccount.referredBy || exchanged.account.referredBy || pendingRef || undefined,
          }
        : firestoreAccount;

      // Save user session locally for instant recognition
      try {
        if (userAccount.email) {
          localStorage.setItem('thiboost_last_login_identifier', userAccount.email);
        }
        localStorage.setItem('thiboost_phone_user_session', JSON.stringify(userAccount));
        window.dispatchEvent(new CustomEvent('thiboost_phone_login', { detail: userAccount }));
        persistActiveSessionAcrossDevices(userAccount);
      } catch {}

      if (onPhoneAuthSuccess) {
        onPhoneAuthSuccess(userAccount);
      }
      if (onAuthSuccessNavigate) {
        onAuthSuccessNavigate();
      }

      setSuccessMsg(
        mode === 'signup'
          ? 'Compte créé avec succès avec Google ! Bienvenue sur ThiBoost.'
          : 'Connexion avec Google réussie ! Bienvenue sur ThiBoost.'
      );

      setTimeout(() => {
        onClose();
        if (mode === 'signup') {
          window.dispatchEvent(new CustomEvent('thiboost_account_registered', { detail: userAccount }));
        }
      }, 600);
    } catch (err: any) {
      const errCode = err?.code || '';
      const errMessage = String(err?.message || '');
      if (
        errCode === 'auth/popup-closed-by-user' ||
        errCode === 'auth/cancelled-popup-request' ||
        errMessage.includes('auth/popup-closed-by-user') ||
        errMessage.includes('auth/cancelled-popup-request')
      ) {
        setError('La fenêtre Google a été fermée avant la fin de la connexion. Veuillez réessayer.');
        return;
      }
      if (errCode === 'auth/popup-blocked' || errMessage.includes('auth/popup-blocked')) {
        setError('Votre navigateur a bloqué la fenêtre Google. Autorisez les pop-ups pour continuer avec Google.');
        return;
      }
      if (errCode === 'auth/unauthorized-domain' || errMessage.includes('auth/unauthorized-domain')) {
        setError(
          `Ce domaine (${window.location.hostname}) n’est pas encore autorisé dans Firebase Auth pour Google Sign-In. Ajoutez-le dans la console Firebase.`
        );
        return;
      }
      if (errCode === 'auth/operation-not-allowed' || errMessage.includes('auth/operation-not-allowed')) {
        setError('La connexion Google n’est pas encore activée dans Firebase Authentication.');
        return;
      }
      setError(err?.message || 'Échec de l’authentification Google. Veuillez réessayer.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      id="auth-modal-overlay"
      onClick={() => {
        if (!mandatory) onClose();
      }}
      className="fixed inset-0 z-[70] overflow-y-auto flex items-center justify-center p-3 sm:p-4 bg-slate-950/75 backdrop-blur-xs animate-in fade-in duration-200"
    >
      <div
        id="auth-modal-card"
        onClick={(e) => e.stopPropagation()}
        className="relative w-full max-w-md my-auto max-h-[92dvh] overflow-y-auto bg-white rounded-3xl shadow-2xl border border-slate-200"
      >
        {/* Top Header Graphic */}
        <div className="bg-gradient-to-r from-slate-950 via-slate-900 to-slate-950 p-6 text-white text-center relative border-b border-amber-500/20">
          {!mandatory && (
            <button
              id="auth-modal-close-btn"
              onClick={onClose}
              className="absolute top-4 right-4 p-2 text-slate-400 hover:text-white rounded-full hover:bg-white/10 transition-colors cursor-pointer"
              aria-label="Fermer"
            >
              <X className="w-5 h-5" />
            </button>
          )}

          <div className="flex justify-center mb-3">
            <BrandLogo size="lg" showText={false} />
          </div>
          <h2 className="text-xl font-black tracking-tight text-white">
            {mode === 'signup' ? 'Créer votre compte' : 'Connexion Espace Client'}
          </h2>
          <p className="text-xs text-amber-200/90 mt-1">
            {mode === 'signup'
              ? 'Inscription rapide et sécurisée uniquement avec votre compte Google'
              : 'Connectez-vous en un clic avec votre compte Google'}
          </p>
        </div>

        {/* Mode Selector Tabs (Se Connecter / S'inscrire) */}
        <div className="flex border-b border-slate-200 bg-slate-50/70 p-1 gap-1">
          <button
            id="auth-tab-signin"
            type="button"
            onClick={() => {
              setMode('signin');
              setAuthChannel('google');
              setError(null);
            }}
            className={`flex-1 min-h-[40px] py-2 text-xs font-bold rounded-xl transition-all cursor-pointer ${
              mode === 'signin'
                ? 'bg-white text-indigo-900 shadow-xs border border-slate-200/80 font-black'
                : 'text-slate-500 hover:text-slate-800'
            }`}
          >
            Se Connecter
          </button>
          <button
            id="auth-tab-signup"
            type="button"
            onClick={() => {
              setMode('signup');
              setAuthChannel('google');
              setError(null);
            }}
            className={`flex-1 min-h-[40px] py-2 text-xs font-bold rounded-xl transition-all cursor-pointer ${
              mode === 'signup'
                ? 'bg-indigo-600 text-white shadow-xs border border-indigo-600 font-black'
                : 'text-slate-500 hover:text-slate-800'
            }`}
          >
            S'inscrire
          </button>
        </div>

        {/* Compact Reassurance Strip (Sign-up only) */}
        {mode === 'signup' && (
          <div className="grid grid-cols-3 divide-x divide-slate-200 bg-slate-50/90 border-b border-slate-200 text-center py-2.5 px-2">
            <div className="flex flex-col items-center gap-0.5 px-1">
              <Zap className="w-3.5 h-3.5 text-amber-500" />
              <span className="text-[10px] font-bold text-slate-700 leading-tight">Actif en 5s</span>
            </div>
            <div className="flex flex-col items-center gap-0.5 px-1">
              <Smartphone className="w-3.5 h-3.5 text-indigo-600" />
              <span className="text-[10px] font-bold text-slate-700 leading-tight">Multi-appareils</span>
            </div>
            <div className="flex flex-col items-center gap-0.5 px-1">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
              <span className="text-[10px] font-bold text-slate-700 leading-tight">100% Google</span>
            </div>
          </div>
        )}

        {/* Modal Body */}
        <div className="p-6 space-y-4">
          {error && (
            <div className="flex items-start gap-2.5 p-3.5 bg-rose-50 border border-rose-200 rounded-2xl text-xs text-rose-800 animate-in fade-in">
              <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {successMsg && (
            <div className="flex items-start gap-2.5 p-3.5 bg-emerald-50 border border-emerald-200 rounded-2xl text-xs text-emerald-800 animate-in fade-in">
              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
              <span>{successMsg}</span>
            </div>
          )}

          {/* GOOGLE-ONLY AUTHENTICATION */}
          <div className="space-y-4 animate-in fade-in duration-200">
            <div className="p-4 bg-slate-50 border border-slate-200/80 rounded-2xl text-center space-y-1.5">
              <p className="text-sm font-black text-slate-900">
                {mode === 'signup'
                  ? 'Inscription unique par Google'
                  : 'Connexion unique par Google'}
              </p>
              <p className="text-xs text-slate-600 leading-relaxed">
                {mode === 'signup'
                  ? 'Aucun mot de passe à mémoriser. Créez votre compte ThiBoost instantanément avec votre compte Google.'
                  : 'Accédez à votre portefeuille, vos recharges et vos commandes en toute sécurité avec votre compte Google.'}
              </p>
            </div>

            {mode === 'signup' && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label
                    htmlFor="auth-google-referral-input"
                    className="text-[11px] font-bold uppercase tracking-wider text-slate-500"
                  >
                    Code parrain (facultatif)
                  </label>
                  <span className="text-[10px] font-bold text-amber-800 bg-amber-100 px-1.5 py-0.5 rounded">
                    Bonus parrainage +10%
                  </span>
                </div>
                <div className="relative">
                  <Gift className="w-4 h-4 text-amber-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-google-referral-input"
                    type="text"
                    value={referralCodeInput}
                    onChange={(e) => setReferralCodeInput(e.target.value.toUpperCase())}
                    placeholder="Ex : TB-12345"
                    className="w-full min-h-[44px] pl-9 pr-3 py-2.5 text-sm bg-slate-50 border border-slate-200 rounded-xl focus:bg-white focus:outline-none focus:ring-2 focus:ring-amber-500/20 focus:border-amber-500 font-mono font-bold text-slate-900 uppercase placeholder:font-sans placeholder:font-normal placeholder:normal-case placeholder:text-slate-400"
                  />
                </div>
              </div>
            )}

            <button
              id={mode === 'signup' ? 'auth-signup-google-btn' : 'auth-signin-google-btn'}
              type="button"
              onClick={handleGoogleSignIn}
              disabled={loading}
              className="w-full min-h-[48px] py-3.5 px-4 bg-white hover:bg-slate-50 text-slate-900 text-sm font-black rounded-xl border-2 border-slate-300 hover:border-indigo-500 shadow-sm flex items-center justify-center gap-3 transition-all cursor-pointer active:scale-[0.98] disabled:opacity-50"
            >
              {loading ? (
                <div className="w-5 h-5 border-2 border-indigo-200 border-t-indigo-600 rounded-full animate-spin" />
              ) : (
                <>
                  <svg className="w-5 h-5 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                    <path
                      fill="#4285F4"
                      d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17z"
                    />
                    <path
                      fill="#34A853"
                      d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.1-6.72-4.93H1.25v3.15C3.26 21.36 7.33 24 12 24z"
                    />
                    <path
                      fill="#FBBC05"
                      d="M5.28 14.27c-.25-.72-.38-1.49-.38-2.27s.13-1.55.38-2.27V6.58H1.25C.45 8.18 0 9.99 0 12s.45 3.82 1.25 5.42l4.03-3.15z"
                    />
                    <path
                      fill="#EA4335"
                      d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.33 0 3.26 2.64 1.25 6.58l4.03 3.15c.95-2.83 3.6-4.98 6.72-4.98z"
                    />
                  </svg>
                  <span>
                    {mode === 'signup' ? "S'inscrire avec Google" : 'Se connecter avec Google'}
                  </span>
                </>
              )}
            </button>

            <p className="text-[11px] text-center text-slate-500">
              L&apos;inscription et la connexion se font exclusivement via Google.
            </p>
          </div>

          {/* Quick toggle between Sign in & Sign up */}
          <div className="text-center pt-3 border-t border-slate-100">
            {mode === 'signup' ? (
              <p className="text-xs text-slate-500">
                Vous avez déjà un compte ?{' '}
                <button
                  type="button"
                  onClick={() => {
                    setMode('signin');
                    setAuthChannel('google');
                    setError(null);
                  }}
                  className="font-bold text-indigo-600 hover:underline cursor-pointer"
                >
                  Se connecter avec Google
                </button>
              </p>
            ) : (
              <p className="text-xs text-slate-500">
                Nouveau sur ThiBoost ?{' '}
                <button
                  type="button"
                  onClick={() => {
                    setMode('signup');
                    setAuthChannel('google');
                    setError(null);
                  }}
                  className="font-bold text-indigo-600 hover:underline cursor-pointer"
                >
                  S&apos;inscrire avec Google
                </button>
              </p>
            )}
          </div>
        </div>

        {/* Footer Security Badge */}
        <div className="bg-slate-50 px-6 py-3 border-t border-slate-200 text-center">
          <p className="text-[10px] text-slate-500 font-medium flex items-center justify-center gap-1">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
            <span>Infrastructure 100% sécurisée & certifiée ThiBoost 🇨🇲</span>
          </p>
        </div>
      </div>
    </div>
  );
};
