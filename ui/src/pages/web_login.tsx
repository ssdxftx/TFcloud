import { Button } from '@heroui/button';
import { CardBody, CardHeader } from '@heroui/card';
import { Input } from '@heroui/input';
import { Tab, Tabs } from '@heroui/tabs';
import { motion } from 'motion/react';
import { type FormEvent, useEffect, useState } from 'react';
import { toast } from 'react-hot-toast';
import { IoKeyOutline, IoMailOutline, IoPersonOutline } from 'react-icons/io5';
import { useNavigate } from 'react-router-dom';

import { apiRequest } from '@/api/client';
import HoverEffectCard from '@/components/effect_card';
import HumanVerification from '@/components/human_verification';
import PlatformLogo from '@/components/platform_logo';
import { title } from '@/components/primitives';
import { ThemeSwitch } from '@/components/theme-switch';
import { useSignAuth } from '@/contexts/auth';
import { useSite } from '@/contexts/site';
import PureLayout from '@/layouts/pure';
import { errorMessage } from '@/utils/sign';

const inputClassNames = {
  label: 'text-black/50 dark:text-white/90',
  input: [
    'bg-transparent',
    'text-black/90 dark:text-white/90',
    'placeholder:text-default-700/50 dark:placeholder:text-white/60',
  ],
  innerWrapper: 'bg-transparent',
  inputWrapper: [
    'shadow-xl',
    'bg-default-100/70',
    'dark:bg-default/60',
    'hover:bg-default-0/70',
    'dark:hover:bg-default/70',
    'group-data-[focus=true]:bg-default-100/50',
    'dark:group-data-[focus=true]:bg-default/60',
    '!cursor-text',
  ],
};

export default function WebLoginPage () {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [emailCode, setEmailCode] = useState('');
  const [loginMode, setLoginMode] = useState<'password' | 'email'>('password');
  const [sendingCode, setSendingCode] = useState(false);
  const [emailCodeSent, setEmailCodeSent] = useState(false);
  const [cooldown, setCooldown] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [challengeVersion, setChallengeVersion] = useState(0);
  const { login, loginWithEmailCode, isAuthenticated } = useSignAuth();
  const site = useSite();
  const navigate = useNavigate();

  useEffect(() => {
    if (isAuthenticated) navigate('/TFYT', { replace: true });
  }, [isAuthenticated, navigate]);

  useEffect(() => {
    if (cooldown <= 0) return;
    const timer = window.setInterval(() => setCooldown((value) => Math.max(0, value - 1)), 1000);
    return () => window.clearInterval(timer);
  }, [cooldown]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!username.trim() || (loginMode === 'password' ? !password : !emailCode)) {
      toast.error(loginMode === 'password' ? '请输入用户名/邮箱和密码' : '请输入邮箱和验证码');
      return;
    }
    if (loginMode === 'password' && site.login_challenge_enabled && !challengeId) {
      toast.error('请先完成人机验证');
      return;
    }
    setSubmitting(true);
    try {
      if (loginMode === 'password') {
        await login(username.trim(), password, challengeId || undefined);
      } else {
        await loginWithEmailCode(username.trim(), emailCode.trim());
      }
      toast.success('登录成功');
      navigate('/TFYT', { replace: true });
    } catch (error) {
      toast.error(errorMessage(error));
      setChallengeId(null);
      setChallengeVersion((current) => current + 1);
    } finally {
      setSubmitting(false);
    }
  };

  const sendEmailCode = async () => {
    const email = username.trim();
    if (!/^\S+@\S+\.\S+$/.test(email)) {
      toast.error('请输入有效的登录邮箱');
      return;
    }
    if (site.login_challenge_enabled && !challengeId) {
      toast.error('发送验证码前请完成人机验证');
      return;
    }
    setSendingCode(true);
    try {
      const result = await apiRequest<{ expires_in: number; resend_after: number }>({
        method: 'POST',
        url: '/auth/login/email-code',
        data: { email, challenge_id: challengeId || '' },
      });
      setEmailCodeSent(true);
      setCooldown(result.resend_after || 60);
      setChallengeId(null);
      setChallengeVersion((current) => current + 1);
      toast.success('如果邮箱已绑定账号，验证码将发送至邮箱');
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSendingCode(false);
    }
  };

  return (
    <>
      <title>登录 - {site.name || '天方云签'}</title>
      <div className='relative isolate min-h-screen overflow-hidden'>
        <div className='tf-auth-bg pointer-events-none fixed inset-0 -z-10' />
        <PureLayout>
          <motion.div
            initial={{ opacity: 0, y: 20, scale: 0.95 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            transition={{ duration: 0.5, type: 'spring', stiffness: 120, damping: 20 }}
            className='w-[608px] max-w-full overflow-hidden px-2 py-8 md:px-8'
          >
            <HoverEffectCard
              className='items-center gap-4 bg-default-50 pb-6 pt-0'
              maxXRotation={3}
              maxYRotation={3}
            >
              <CardHeader className='inline-block max-w-lg justify-center text-center'>
                <div className='flex w-full items-center justify-center gap-2 pt-10'>
                  <PlatformLogo size='7em' />
                  <div>
                    <span className={title()}>天方&nbsp;</span>
                    <span className={title({ color: 'violet' })}>云签&nbsp;</span>
                  </div>
                </div>
                <ThemeSwitch className='absolute right-4 top-4' />
              </CardHeader>

              <CardBody className='flex gap-5 px-5 py-5 md:px-10'>
                <form className='flex flex-col gap-5' onSubmit={(event) => void submit(event)}>
                  <Tabs
                    fullWidth
                    aria-label='登录方式'
                    color='primary'
                    selectedKey={loginMode}
                    variant='underlined'
                    onSelectionChange={(key) => {
                      setLoginMode(String(key) === 'email' ? 'email' : 'password');
                      setChallengeId(null);
                      setChallengeVersion((current) => current + 1);
                    }}
                  >
                    <Tab key='password' title='密码登录' />
                    <Tab key='email' title='邮箱验证码登录' />
                  </Tabs>
                  <Input
                    autoFocus
                    autoComplete='username'
                    classNames={inputClassNames}
                    isDisabled={submitting}
                    label={loginMode === 'password' ? '用户名或邮箱' : '登录邮箱'}
                    name='username'
                    placeholder={loginMode === 'password' ? '请输入用户名或邮箱' : '请输入绑定邮箱'}
                    radius='lg'
                    size='lg'
                    startContent={loginMode === 'password' ? <IoPersonOutline className='pointer-events-none mb-0.5 shrink-0 text-slate-400' /> : <IoMailOutline className='pointer-events-none mb-0.5 shrink-0 text-slate-400' />}
                    value={username}
                    onValueChange={setUsername}
                  />
                  {loginMode === 'password' ? <Input
                    autoComplete='current-password'
                    classNames={inputClassNames}
                    isDisabled={submitting}
                    label='密码'
                    name='password'
                    placeholder='请输入密码'
                    radius='lg'
                    size='lg'
                    startContent={<IoKeyOutline className='pointer-events-none mb-0.5 shrink-0 text-slate-400' />}
                    type='password'
                    value={password}
                    onValueChange={setPassword}
                  /> : <Input
                    autoComplete='one-time-code'
                    classNames={inputClassNames}
                    endContent={<Button type='button' size='sm' variant='light' color='primary' isLoading={sendingCode} isDisabled={cooldown > 0} onPress={() => void sendEmailCode()}>{cooldown > 0 ? `${cooldown}s` : emailCodeSent ? '重新发送' : '发送验证码'}</Button>}
                    isDisabled={submitting}
                    label='邮箱验证码'
                    name='email_code'
                    placeholder='请输入6位验证码'
                    radius='lg'
                    size='lg'
                    startContent={<IoKeyOutline className='pointer-events-none mb-0.5 shrink-0 text-slate-400' />}
                    value={emailCode}
                    onValueChange={setEmailCode}
                  />}
                  {site.login_challenge_enabled && <HumanVerification key={challengeVersion} disabled={submitting} onVerified={setChallengeId} />}
                  <Button
                    className='mx-10 mt-5 py-7 text-lg'
                    color='primary'
                    isLoading={submitting}
                    isDisabled={loginMode === 'password' && site.login_challenge_enabled && !challengeId}
                    radius='full'
                    size='lg'
                    type='submit'
                    variant='shadow'
                  >
                    {!submitting && (
                      <PlatformLogo className='-ml-8' size='2em' />
                    )}
                    {loginMode === 'password' ? '登录' : '邮箱验证码登录'}
                  </Button>
                  {site.registration_enabled && (
                    <Button
                      className='w-full'
                      isDisabled={submitting}
                      radius='full'
                      type='button'
                      variant='light'
                      onPress={() => navigate('/register')}
                    >
                      没有账号？立即注册
                    </Button>
                  )}
                  <Button
                    className='w-full'
                    isDisabled={submitting}
                    radius='full'
                    type='button'
                    variant='light'
                    onPress={() => navigate('/forgot-password')}
                  >
                    忘记密码
                  </Button>
                </form>
              </CardBody>
            </HoverEffectCard>
          </motion.div>
        </PureLayout>
      </div>
    </>
  );
}
