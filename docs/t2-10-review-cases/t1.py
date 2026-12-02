from omna_plugin.engine import _code_not_secret as f
cases = ["ADMIN_123","WELCOME_1","CHANGEME_123","LETMEIN_1","CORRECT_HORSE_BATTERY_STAPLE","TIGER_SCOTT","SUMMER_2024","P_W1","AB_12","X_Y","a1b2c","7KXQ2","Ab1!x","#4821","12-34","4821","  $ab1","ab1==","QUJD==","pw$1","abc12$1","hunter$(","密码1","𝐀𝐁𝐂𝟏𝟐𝟑","  4821=","Pa$$w","xy  $12345678","ab$((","=1234","1234$9","12 34", "A-B_C_1"]
for e in ["GENERIC_SECRET","PASSWORD","API_KEY"]:
    print(e, [c for c in cases if f(c, e)])
