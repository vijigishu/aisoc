import { useEffect } from 'react';
import { EMAIL_SECURITY_URL } from '../config/navigation';

export function EmailSecurityPage() {
  useEffect(() => {
    window.location.href = EMAIL_SECURITY_URL;
  }, []);

  return (
    <div className="p-6 space-y-3">
      <h1 className="text-2xl font-bold text-white">Email Security</h1>
      <p className="text-sm text-gray-500">
        Redirecting to <span className="text-cyan-400">{EMAIL_SECURITY_URL}</span>
      </p>
      <a
        href={EMAIL_SECURITY_URL} 
        className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-sm font-medium text-cyan-400 hover:bg-cyan-500/20 transition-all"
      >
        Open link
      </a>
    </div>
  );
}

