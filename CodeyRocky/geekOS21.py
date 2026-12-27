import codey
import event
import rocky
import time
import random
import sys

# The system after start is controled by Potentiometr (Volume wheel) and A B C buttones.
# Potentiometer scroll through menu
# A - Accept
# B - Back (Up from submenu)
# C - Cancel (Back to MainMenu)
#
# ##EMOS Ir codes 
# EMOS is NEC coded remote below is mapping of codes(DEC) to buttons on remote
#|Button|Address|Command|
#|Power|1|25|
#|Mute|1|5|
#|Red|1|82|
#|Green|1|87|
#|Yellow|1|30|
#|Blue|1|17|
#|Rew(<<)|1|74|
#|Fwd(>>)|1|8|
#|Prew(|<<)|1|85|
#|Next(>>|)|1|67|
#|Play|1|91|
#|Pause|1|7|
#|Stop|1|68|
#|USB|1|79|
#|Sub|1|12|
#|Text|1|94|
#|Goto|1|66|
#|Audio|1|64|
#|EPG|1|88|
#|Info|1|20|
#|Menu|1|73|
#|Exit|1|86|
#|Up|1|80|
#|Down|1|18|
#|Right|1|23|
#|Left|1|22|
#|OK|1|19|
#|Vol+|1|16|
#|Vol-|1|116|
#|Ch+|1|216|
#|Ch-|1|316|
#|1|1|1|
#|2|1|9|
#|3|1|13|
#|4|1|2|
#|5|1|10|
#|6|1|14|
#|7|1|3|
#|8|1|11|
#|9|1|15|
#|0|1|65|
#|Recall|1|27|
#|TV/Radio|1|81|

def NECCommandName(address,command):
    if address == 1:
        if command == 25:  return "Power"
        elif command == 5:  return "Mute"
        elif command == 82: return "Red"
        elif command == 87: return "Green"
        elif command == 30: return "Yellow"
        elif command == 17: return "Blue"
        elif command == 74: return "Rew"
        elif command == 8:  return "Fwd"
        elif command == 85: return "Prev"
        elif command == 67: return "Next"
        elif command == 91: return "Play"
        elif command == 7:  return "Pause"
        elif command == 68: return "Stop"
        elif command == 79: return "USB"
        elif command == 12: return "Sub"
        elif command == 94: return "Text"
        elif command == 66: return "Goto"
        elif command == 64: return "Audio"
        elif command == 88: return "EPG"
        elif command == 20: return "Info"
        elif command == 73: return "Menu"
        elif command == 86: return "Exit"
        elif command == 80: return "Up"
        elif command == 18: return "Down"
        elif command == 23: return "Right"
        elif command == 22: return "Left"
        elif command == 19: return "OK"
        elif command == 16: return "Vol+"
        elif command == 116: return "Vol-"
        elif command == 216: return "Ch+"
        elif command == 316: return "Ch-"
        elif command == 1:  return "1"
        elif command == 9:  return "2"
        elif command == 13: return "3"
        elif command == 2:  return "4"
        elif command == 10: return "5"
        elif command == 14: return "6"
        elif command == 3:  return "7"
        elif command == 11: return "8"
        elif command == 15: return "9"
        elif command == 65: return "0"
        elif command == 27: return "Recall"
        elif command == 81: return "TV/Radio"

    return "Unknown"


def Battery():
    # Read battery percentage
    p = codey.battery.get_percentage()
    v = codey.battery.get_voltage()
    v = codey.battery.get_voltage()
    vs = str(v)
    v = vs[0:3]

    # Convert percentage to index 0–10
    idx = p // 10
    if idx > 10:
        idx = 10

    # Build battery image dynamically
    filled = "7e" * (1 + idx)
    empty = "42" * (10 - idx)
    img = "0000" + filled + empty + "7e3c00"

    # Modes: 0 = image, 1 = text
    show_mode = 0
    last_mode = -1   # force initial draw

    print("Battery")
    print("Percentage: " + str(p) + "%")
    print("Voltage: " + v + "V")

    while True:
        pot_value = codey.potentiometer.get_value()
        show_mode = pot_value // 10
        if show_mode > 2:
            show_mode = 2

        # Draw only when mode changes
        if show_mode != last_mode:
            if show_mode == 0:
                codey.display.show_image(img, 0, 0)
            elif show_mode == 1: 
                codey.display.show(str(p) + "%")
            else:
                codey.display.show(v + "V")
            last_mode = show_mode

        time.sleep(0.03)
        if codey.button_b.is_pressed() or codey.button_c.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

def Dice(min_rnd, max_rnd):
    shaken = False
    codey.display.show("Shake")
    while True:
        if codey.motion_sensor.get_shake_strength() > 50:
            shaken = True
            rnd_number = str(random.randint(min_rnd, max_rnd))
            
        if shaken:
            codey.display.show(rnd_number)
            shaken = False
            time.sleep(2)

        time.sleep(0.03)
        if codey.button_b.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            DiceMenu()
        elif codey.button_c.is_pressed():
            print("DEBUG:button_c:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

def SoundMenu():
    global menu_pos
    print("MainMenu.SoundMenu")
    codey.display.show("Sound") 
    menu_pos = "MainMenu.SoundMenu"
    sound_menu = [ "Volume", "Words", "Sounds", "Emotions", "LoudnessMonitor"]
    pot_value = codey.potentiometer.get_value()
    menu_index = pot_value // 10
    if menu_index >= len(sound_menu):
        menu_index = len(sound_menu) - 1
    
    menu_pos = "MainMenu.SoundMenu ." + sound_menu[menu_index]
    last_index = menu_index
    
    while True:
        pot_value = codey.potentiometer.get_value()
        menu_index = pot_value // 10
        if menu_index >= len(sound_menu):
            menu_index = len(sound_menu) - 1
    
        if menu_index != last_index:
            codey.display.show(sound_menu[menu_index])
            print(sound_menu[menu_index])
            last_index = menu_index
            menu_pos = "MainMenu.SoundMenu." + sound_menu[menu_index]
    
        time.sleep(0.05)
        if codey.button_a.is_pressed():
            print("DEBUG:button_a:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            if menu_pos == "MainMenu.SoundMenu.Volume":
                Volume()
            elif menu_pos == "MainMenu.SoundMenu.Words":
                PlayMenu("word")
            elif menu_pos == "MainMenu.SoundMenu.Sounds":
                PlayMenu("sound")
            elif menu_pos == "MainMenu.SoundMenu.Emotions":
                PlayMenu("emotion")
            elif menu_pos == "MainMenu.SoundMenu.LoudnessMonitor":
                LoudnessMonitor()
        if codey.button_b.is_pressed() or codey.button_c.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

def Volume():
    global menu_pos
    print("MainMenu.SoundMenu.Volume")
    codey.display.show("Volume") 
    menu_pos = "MainMenu.SoundMenu.Volume"
    while True:
        pot_value = codey.potentiometer.get_value()
        codey.display.show(pot_value)
        time.sleep(0.05)
        if codey.button_a.is_pressed():
            codey.speaker.set_volume(pot_value)
        if codey.button_b.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            SoundMenu()
        if codey.button_c.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

def PlayMenu(list_type="word"):
    global menu_pos
    if list_type == "word":
        sound_list = [ "hello", "hi", "bye", "yeah", "wow",]
    elif list_type == "emotion":
        sound_list = [ "laugh", "hum", "sad", "sigh", "annoyed", "angry", "pettish", "curious", "embarrassed", "ready", "sprint", "snore", "meow", "start", "switch" ]
    elif list_type == "sound":
        sound_list = [ "beeps", "explosion", "gotcha", "jump", "laser", "right", "wrong", "score", "shot", "step_1", "step_2", "warning" ]
    #seems not work: "buzz", "air-out", "painful", "level-up", "low-energy", "metal-clash", "prompt-tone", "ringtone",, "activate", "scared"
    global menu_pos
    print("MainMenu.SoundMenu.PlayMenu")
    codey.display.show("SayWord") 
    menu_pos = "MainMenu.SoundMenu.PlayMenu"
    pot_value = codey.potentiometer.get_value()
    menu_index = pot_value // 5
    if menu_index >= len(sound_list):
        menu_index = len(sound_list) - 1

    menu_pos = "MainMenu.SoundMenu." + sound_list[menu_index]
    last_index = menu_index
        
    while True:
        pot_value = codey.potentiometer.get_value()
        menu_index = pot_value // 5
        if menu_index >= len(sound_list):
             menu_index = len(sound_list) - 1
        
        if menu_index != last_index:
            codey.display.show(sound_list[menu_index])
            print(sound_list[menu_index])
            last_index = menu_index
            menu_pos = "MainMenu.SoundMenu." + sound_list[menu_index]
        
        time.sleep(0.05)
        if codey.button_a.is_pressed():
            print("DEBUG:button_a:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            Play(sound_list[menu_index])
        if codey.button_b.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            SoundMenu()
        if codey.button_c.is_pressed():
            print("DEBUG:button_c:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

def Play(sound_file):
    global menu_pos
    file_name = sound_file
    codey.speaker.play_melody(file_name)

def FindLine():
    pass

def FollowLine10():
    speed = 5

    #check if codey rocky is ready to run
    while True:
        if not codey.is_rocky_connected():
            codey.led.show(255, 0, 0)
            codey.display.show("R:NA") #Rocky not Available
        elif not rocky.color_ir_sensor.is_obstacle_ahead(): #Not on ground or on edge 
            rocky.stop()
            codey.led.show(255, 165, 0)
        else:
            codey.led.show(0, 255, 0)
            break
        time.sleep(0.5)

    greyness = rocky.color_ir_sensor.get_greyness()
    codey.display.show(str(greyness))

    #wait for button A to start line following   
    while True:
        greyness = rocky.color_ir_sensor.get_greyness()
        codey.display.show(str(greyness))
        if codey.button_a.is_pressed():
            print("DEBUG:button_a:menu_pos: " + menu_pos)
            break
        time.sleep(0.1)

    #running rocky only when is the ground and not on edge
    while rocky.color_ir_sensor.is_obstacle_ahead():
        greyness = rocky.color_ir_sensor.get_greyness()
        codey.display.show(str(greyness))
        if greyness > 60:
            rocky.forward(speed)
        else:
            rocky.stop()
            angle = 0
            while greyness < 60 and angle < 50:
                angle += 1
                rocky.turn_left_by_degree(angle, speed = 1)
                greyness = rocky.color_ir_sensor.get_greyness()
                codey.display.show(str(greyness))
                if greyness < 60:
                    rocky.turn_right_by_degree(angle*2, speed = 1) #to return to original direction
                    greyness = rocky.color_ir_sensor.get_greyness()
                    codey.display.show(str(greyness))
            if angle >= 50:
                rocky.turn_left_by_degree(angle, speed = 1) #to return to original direction
                rocky.stop()
                codey.display.show("Lost")
                break


        if not codey.is_rocky_connected():
            rocky.stop()
            codey.led.show(255, 0, 0)
            codey.display.show("R:NA") #Rocky not Available
        elif not rocky.color_ir_sensor.is_obstacle_ahead(): #Not on ground or on edge 
            rocky.stop()
            codey.led.show(255, 165, 0)
        else:
            codey.led.show(0, 255, 0)
        
        if codey.button_b.is_pressed() or codey.button_c.is_pressed():
                rocky.stop()
                print("DEBUG:button_b:menu_pos: " + menu_pos)
                codey.stop_other_scripts()
                MainMenu()  

def FollowLine20():
    BASE_SPEED = 2
    TARGET = 55      # Midpoint between white surface and black line readings
    KP = 0.65        # Proportional gain: higher = sharper steering correction
    last_error = 0  

    #check if codey rocky is ready to run
    while True:
        if not codey.is_rocky_connected():
            codey.led.show(255, 0, 0)
            codey.display.show("R:NA") #Rocky not Available
        elif not rocky.color_ir_sensor.is_obstacle_ahead(): #Not on ground or on edge 
            rocky.stop()
            codey.led.show(255, 165, 0)
        else:
            codey.led.show(0, 255, 0)
            break
        time.sleep(0.5)
    
    greyness = rocky.color_ir_sensor.get_greyness()
    codey.display.show(str(greyness))
    
    #wait for button A to start line following   
    while True:
        greyness = rocky.color_ir_sensor.get_greyness()
        codey.display.show(str(greyness))
        if codey.button_a.is_pressed():
            print("DEBUG:button_a:menu_pos: " + menu_pos)
            break
        time.sleep(0.1)

    while True:
        # Read reflected light intensity (0-100); tune TARGET to your surface
        reading = rocky.color_ir_sensor.get_greyness()
        if reading < TARGET:
            error = TARGET - reading
        else:
            error = 0

        codey.display.show("E:" + str(error))

        # Positive error steers one way, negative error steers the other
        correction = KP * error
        left_speed = BASE_SPEED + correction
        right_speed = BASE_SPEED - correction
        if left_speed > 10:
            left_speed = 10
        if left_speed < -10:
            left_speed = -10
        if right_speed > 10:
            right_speed = 10
        if right_speed < -10:
            right_speed = -10

        # Use differential wheel speeds if available in your firmware build,
        # or adjust turn rate smoothly in your loop
        rocky.drive(left_speed, right_speed)

        last_error = error

        if not codey.is_rocky_connected():
            rocky.stop()
            codey.led.show(255, 0, 0)
            codey.display.show("R:NA") #Rocky not Available
        elif not rocky.color_ir_sensor.is_obstacle_ahead(): #Not on ground or on edge 
            rocky.stop()
            codey.led.show(255, 165, 0)
        else:
            codey.led.show(0, 255, 0)
                
        if codey.button_b.is_pressed() or codey.button_c.is_pressed():
            rocky.stop()
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

        time.sleep(0.005)

def FollowLine():
    speed = 5

    #check if codey rocky is ready to run
    while True:
        if not codey.is_rocky_connected():
            codey.led.show(255, 0, 0)
            codey.display.show("R:NA") #Rocky not Available
        elif not rocky.color_ir_sensor.is_obstacle_ahead(): #Not on ground or on edge 
            rocky.stop()
            codey.led.show(255, 165, 0)
        else:
            codey.led.show(0, 255, 0)
            break
        time.sleep(0.5)

    greyness = rocky.color_ir_sensor.get_greyness()
    codey.display.show(str(greyness))

    #wait for button A to start line following   
    while True:
        if codey.button_a.is_pressed():
            greyness = rocky.color_ir_sensor.get_greyness()
            codey.display.show(str(greyness))
            print("DEBUG:button_a:menu_pos: " + menu_pos)
            time.sleep(0.1)
            break

    #running rocky only when is the ground and not on edge
    while rocky.color_ir_sensor.is_obstacle_ahead():
        greyness = rocky.color_ir_sensor.get_greyness()
        codey.display.show(str(greyness))
        if greyness > 60:
            rocky.forward(speed)
        else:
            rocky.stop()
            angle = 0
            while greyness < 60 and angle < 50:
                angle += 1
                rocky.turn_left_by_degree(1, speed = 10)
                greyness = rocky.color_ir_sensor.get_greyness()
                codey.display.show(str(greyness))
            if angle >= 50:    
                rocky.turn_right_by_degree(angle, speed = 5) #to return to original direction
                angle = 0
                while greyness < 60 and angle < 50:
                    angle += 1
                    rocky.turn_right_by_degree(1, speed = 10)
                    greyness = rocky.color_ir_sensor.get_greyness()
                    codey.display.show(str(greyness))
            if angle >= 50:
                rocky.turn_left_by_degree(angle, speed = 5) #to return to original direction
                rocky.stop()
                codey.display.show("Lost")
                break


        if not codey.is_rocky_connected():
            rocky.stop()
            codey.led.show(255, 0, 0)
            codey.display.show("R:NA") #Rocky not Available
        elif not rocky.color_ir_sensor.is_obstacle_ahead(): #Not on ground or on edge 
            rocky.stop()
            codey.led.show(255, 165, 0)
        else:
            codey.led.show(0, 255, 0)
        
        time.sleep(0.1)
        if codey.button_b.is_pressed() or codey.button_c.is_pressed():
                rocky.stop()
                print("DEBUG:button_b:menu_pos: " + menu_pos)
                codey.stop_other_scripts()
                MainMenu()   

def IRDrive():
    speed = 10
    obstacle_detection = True
    obstacle_detection_until = 0

    sun_glasses = "207c7e7e7e7e7c20207c7e7e7e7e7c20"
    codey.display.show_image(sun_glasses, 0, 0)

    while True:

        # --- AUTO RE-ENABLE OBSTACLE DETECTION AFTER TIMEOUT ---
        if not obstacle_detection and time.time() > obstacle_detection_until:
            obstacle_detection = True
            codey.led.show(0, 0, 255)  # optional visual feedback
            codey.display.show("OD ON")
            time.sleep(0.3)
            codey.display.show_image(sun_glasses, 0, 0)

        nec_address, nec_command = codey.ir.receive_remote_code()

        if nec_command != 0:
            nec_cmd_name = NECCommandName(nec_address,nec_command)

            # Power
            if nec_cmd_name == "Power":
                rocky.stop()

            # Red (-1)
            elif nec_cmd_name == "Red":
                speed = speed - 1
                if speed < 0:
                    speed = 0
                codey.display.show(speed)
                time.sleep(0.5)

            # Green (+1)
            elif nec_cmd_name == "Green":
                speed = speed + 1
                if speed > 100:
                    speed = 100
                codey.display.show(speed)
                time.sleep(0.5)

            # Yellow (90° left)
            elif nec_cmd_name == "Yellow":
                rocky.turn_left_by_degree(90, speed)

            # Blue (180° left)
            elif nec_cmd_name == "Blue":
                rocky.turn_left_by_degree(180, speed)

            # Rew (<<) -1
            elif nec_cmd_name == "Rew":
                speed = speed - 1
                if speed < 0:
                    speed = 0
                codey.display.show(speed)
                time.sleep(0.5)

            # Fwd (>>) +1
            elif nec_cmd_name == "Fwd":
                speed = speed + 1
                if speed > 100:
                    speed = 100
                codey.display.show(speed)
                time.sleep(0.5)

            # Prev (|<<) -10
            elif nec_cmd_name == "Prev":
                speed = speed - 10
                if speed < 0:
                    speed = 0
                codey.display.show(speed)
                time.sleep(0.5)

            # Next (>>|) +10
            elif nec_cmd_name == "Next":
                speed = speed + 10
                if speed > 100:
                    speed = 100
                codey.display.show(speed)
                time.sleep(0.5)

            # Info
            elif nec_cmd_name == "Info":
                codey.display.show(speed)
                #codey.broadcast("Speed:" + str(speed))

            # Menu
            elif nec_cmd_name == "Menu":
                codey.led.off()
                codey.display.show("Menu:")
                return

            # Exit
            elif nec_cmd_name == "Exit":
                codey.led.off()
                codey.display.show("Menu:")
                return

            # Up (forward)
            elif nec_cmd_name == "Up":
                if rocky.color_ir_sensor.is_obstacle_ahead() and obstacle_detection:
                    rocky.stop()
                    codey.led.show(255, 0, 0)
                    codey.display.show("Obstacle")
                else:
                    rocky.forward(speed)
                    codey.led.show(0, 255, 0)
                    codey.display.show_image(sun_glasses, 0, 0)

            # Down (backward)
            elif nec_cmd_name == "Down":
                rocky.backward(speed)
                codey.display.show_image(sun_glasses, 0, 0)
                codey.led.show(0, 255, 0)

            # Right
            elif nec_cmd_name == "Right":
                rocky.turn_right(speed)
                codey.display.show_image(sun_glasses, 0, 0)
                codey.led.show(0, 255, 0)

            # Left
            elif nec_cmd_name == "Left": 
                rocky.turn_left(speed)
                codey.display.show_image(sun_glasses, 0, 0)
                codey.led.show(0, 255, 0)

            # Play - disable obstacle detection for 60 seconds
            elif nec_cmd_name == "Play":
                obstacle_detection = False
                obstacle_detection_until = time.time() + 60
                codey.display.show("OD OFF")
                time.sleep(0.3)
                codey.display.show_image(sun_glasses, 0, 0)

            # Stop - enable obstacle detection immediately
            elif nec_cmd_name == "Stop": 
                obstacle_detection = True
                obstacle_detection_until = 0
                codey.display.show("OD ON")
                time.sleep(0.3)
                codey.display.show_image(sun_glasses, 0, 0)

        else:
            rocky.stop()

        if codey.button_b.is_pressed() or codey.button_c.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

def NECIrDecoder():
    print("NEC Ir Decoder")
    print("Display recieved Infrared NEC Commands in format Address:Command")
    codey.display.show("NEC Ir Decoder")
    codey.broadcast("NEC Ir Decoder")
    last = None

    while True:
        nec_address, nec_command = codey.ir.receive_remote_code()
        
        if nec_command != 0 and nec_command != last:
            text = "{}:{}".format(nec_address, nec_command)
            codey.display.show(text)
            print(text)
            last = nec_command

        time.sleep(0.05)
        if codey.button_b.is_pressed() or codey.button_c.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

def LoudnessMonitor():
    history = [0] * 16
    samples = 20

    while True:
        # 1. Read sound sensor (0 to 100)
        loudness = codey.sound_sensor.get_loudness()
        max_loudness = 0
        for _ in range(samples):
                loudness = codey.sound_sensor.get_loudness()
                if loudness > max_loudness:
                        max_loudness = loudness
                time.sleep(0.005)

        # 2. Map loudness (0-100) to pixel height (0 to 7)
        height = int((max_loudness / 100) * 7)
    
        # 3. Shift history buffer to the left & insert new value on right
        history.pop(0)
        history.append(height)
    
        # 4. Render updated array to display
        codey.display.clear()
        for x in range(16):
                y_val = 7 - history[x]  # Invert Y so high volume is at top
                codey.display.set_pixel(x, y_val, True)
        time.sleep(0.01)
        if codey.button_b.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            SoundMenu()
        if codey.button_c.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

def IrBadge():
    print("IrBadge: waiting for IR message")
    codey.display.show("g33k")
    #codey.ir.send("Ir Ready")
    message = ""
    nec_command = 0
    prev_cmd = 0
    while True:
        nec_address, nec_command = codey.ir.receive_remote_code()
        if nec_command != 0:
            if prev_cmd != nec_command:
                prev_cmd = nec_command
                print("Received NEC command: {}:{}".format(nec_address, nec_command))
                if nec_command == 10:
                    codey.display.show(message)
                    message = ""
                elif nec_command == 31:
                    continue  # Ignore this command (used as a separator)
                else:
                    message = message + chr(nec_command)

        if codey.button_b.is_pressed() or codey.button_c.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()

def DiceMenu():
    global menu_pos
    print("Dice")
    codey.broadcast("Dice")
    codey.display.show("Dice") 
    menu_pos = "MainMenu.DiceMenu"
    dice_menu = ["6d", "10d", "20d", "100d", "2:6d"]
    pot_value = codey.potentiometer.get_value()
    menu_index = pot_value // 10
    if menu_index >= len(dice_menu):
        menu_index = len(dice_menu) - 1

    menu_pos = "MainMenu.DiceMenu." + dice_menu[menu_index]
    last_index = menu_index

    while True:
        pot_value = codey.potentiometer.get_value()
        menu_index = pot_value // 10
        if menu_index >= len(dice_menu):
            menu_index = len(dice_menu) - 1

        if menu_index != last_index:
            codey.display.show(dice_menu[menu_index])
            print(dice_menu[menu_index])
            last_index = menu_index
            menu_pos = "MainMenu.DiceMenu." + dice_menu[menu_index]

        time.sleep(0.05) 
        if codey.button_a.is_pressed():
            print("DEBUG:button_a:menu_pos: " + menu_pos)
            codey.stop_other_scripts() 
            if menu_pos == "MainMenu.DiceMenu.6d":
                Dice(1,6)
            elif menu_pos == "MainMenu.DiceMenu.10d":
                Dice(1,10)
            elif menu_pos == "MainMenu.DiceMenu.20d":
                 Dice(1,20)
            elif menu_pos == "MainMenu.DiceMenu.100d":
                Dice(1,100)
            elif menu_pos == "MainMenu.DiceMenu.2:6d":
                Dice(2,12) 
        if codey.button_b.is_pressed() or codey.button_c.is_pressed():
            print("DEBUG:button_b:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            MainMenu()         


def MainMenu():
    global menu_pos
    menu_pos = "MainMenu"
    codey.led.off()

    print("MainMenu")
    #codey.ir.send("MainMenu")
    codey.display.show("MainMenu")

    menu = ["MainMenu", "IRDrive", "Battery", "DiceMenu", "NECIrDecoder", "SoundMenu", "IrBadge","FollowLine"]
    menu_index = 0
    pot_value = codey.potentiometer.get_value()
    menu_index = pot_value // 10
    if menu_index >= len(menu):
        menu_index = len(menu) - 1
    
    menu_pos = "MainMenu." + menu[menu_index]
    last_index = menu_index
     
    # show first item
    codey.display.show(menu[menu_index])
    print(menu[menu_index])

    while True:
        pot_value = codey.potentiometer.get_value()
        menu_index = pot_value // 10
        if menu_index >= len(menu):
            menu_index = len(menu) - 1

        if menu_index != last_index:
            codey.display.show(menu[menu_index])
            #codey.ir.send(menu[menu_index])
            print(menu[menu_index])
            last_index = menu_index
            menu_pos = "MainMenu." + menu[menu_index]
        
        time.sleep(0.05)
        if codey.button_a.is_pressed():
            print("DEBUG:button_a:menu_pos: " + menu_pos)
            codey.stop_other_scripts()
            if menu_pos == "MainMenu":
                MainMenu()
            elif menu_pos == "MainMenu.IRDrive":
                IRDrive()
            elif menu_pos == "MainMenu.Battery":
                Battery()
            elif menu_pos == "MainMenu.DiceMenu":
                DiceMenu()
            elif menu_pos == "MainMenu.NECIrDecoder":
                NECIrDecoder()
            elif menu_pos == "MainMenu.SoundMenu":
                SoundMenu()
            elif menu_pos == "MainMenu.LoudnessMonitor":
                LoudnessMonitor()
            elif menu_pos == "MainMenu.IrBadge":
                IrBadge()
            elif menu_pos == "MainMenu.FollowLine":
                FollowLine20()

# GLOBAL VARIABLE DEFINITION
menu_pos = "MainMenu"
osVersion = "2.1.m"
    
@event.start
def start_cb():
    print("geek OS " + osVersion)
    #codey.ir.send("geek OS " + osVersion)
    global menu_pos
    simple_eyes="00003c7e7e3c000000003c7e7e3c0000"
    codey.display.show_image(simple_eyes,0,0)
    codey.speaker.play_melody("hello")
    #codey.ir.send("hello")
    time.sleep(1.00)
    menu_pos = "MainMenu"
    MainMenu()

