import { useState } from 'react';

export default function Login({ onGirisBasarili }) {
  const [email, setEmail] = useState('');
  const [sifre, setSifre] = useState('');

  const girisYap = (e) => {
    e.preventDefault();
    
    if (email !== '' && sifre !== '') {
      onGirisBasarili(email);
    } else {
      alert("Lütfen e-posta ve şifre girin!");
    }
  };

  return (
    <div className="login-container">
      <div className="login-card">
        <h2>Hoş Geldiniz</h2>
        <p>Demo girişi için örnek bilgiler kullanın.</p>
        
        <form onSubmit={girisYap} className="login-form">
          <input required 
            type="email" 
            placeholder="E-posta" 
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="login-input"
          />
          <input required 
            type="password" 
            placeholder="Şifre" 
            value={sifre}
            onChange={(e) => setSifre(e.target.value)}
            className="login-input"
          />
          <button type="submit" className="login-btn">Giriş Yap</button>
        </form>
        <button className="demo" onClick={() => onGirisBasarili("demo@example.com")}>Demoyu aç →</button>
      </div>
    </div>
  );
}