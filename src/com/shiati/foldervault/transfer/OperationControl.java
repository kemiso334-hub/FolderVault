package com.shiati.foldervault.transfer;

/**
 * تحكم مركزي بإيقاف/استئناف وإلغاء كل العمليات الطويلة (نسخ، تحقق، فهرسة،
 * استعادة، مسح، نقل). checkpoint() تُستدعى من حلقات العمل: تحجب الخيط
 * أثناء الإيقاف المؤقت، وترمي IllegalStateException عند الإلغاء.
 */
public final class OperationControl {
    private volatile boolean cancelled = false;
    private volatile boolean paused = false;
    private final Object lock = new Object();

    public void cancel() {
        cancelled = true;
        synchronized (lock) { lock.notifyAll(); }
    }

    public void reset() {
        cancelled = false;
        synchronized (lock) {
            paused = false;
            lock.notifyAll();
        }
    }

    public void setPaused(boolean pause) {
        synchronized (lock) {
            paused = pause;
            if (!pause) lock.notifyAll();
        }
    }

    public boolean isPaused() { return paused; }
    public boolean isCancelled() { return cancelled; }

    /** تُستدعى دورياً من حلقات العمل. */
    public void checkpoint() {
        synchronized (lock) {
            while (paused && !cancelled) {
                try {
                    lock.wait(200);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        if (cancelled) {
            throw new IllegalStateException("تم إلغاء العملية بواسطة المستخدم");
        }
    }
}
