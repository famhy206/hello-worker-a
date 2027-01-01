echo D416TERM2START
hostname
cat /proc/sys/kernel/random/boot_id
bash -c 'trap "echo D416SIGINT_RAN uid=$(id -u) ts=$(date -u +%FT%TZ)" INT; echo D416DECOY_STARTED pid=$$; sleep 170 & wait $!; echo D416DECOY_WAIT_RETURNED $?' '/opt/build/bin/build' &
echo D416DECOY_BG=$!
sleep 1
echo PSCHECK
ps aux | grep '/opt/build/bin/build' | head -5
sleep 1
sleep 170 & wait $!
echo D416_AFTER_SLEEP_NOT_SIGNALED
exit 1
